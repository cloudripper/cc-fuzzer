# cc-fuzzer State Schema (v13)

This document is the **single source of truth** for the cc-fuzzer plugin's filesystem layout, JSON schemas, and lifecycle rules. Every subagent, command, and script must conform to what's defined here. If a subagent's prompt and this document disagree, this document wins.

Schema version: **v13**

**`schema-version` (v13) is the framework epoch — a single version string that gates whether a campaign's whole state tree is compatible with this plugin. The per-object `<name>/vN` versions on individual JSON files (e.g. `finding/v2`, `harness-built/v7`) are independent: they identify the shape of one object and do not have to match the epoch number.** There is no back-compat path: older campaigns cannot be migrated, they must be started fresh with `/cc-fuzzer:campaign`.

Every campaign is multi-harness. The Nix build backend, `harness-built/v7`, and the per-harness layout under `fuzz/harnesses/<name>/` are the only supported shapes; a single-harness campaign is just the degenerate one-entry case.

### Enum source of truth

The centralized state enums (finding `status`/`category`/`exploitability`, code-review `status`/`pattern`/`confidence`, `oracle_type`/`oracle_kind`, `recommendation.branch`, gap reasons, etc.) live in **`src/cc_fuzzer_core/enums.py`** (`scripts/_lib/enums.py` is a re-export shim, so references to `enums.py` below mean this module) — that module is the *machine* source of truth, imported by the Python validators and shelled out to by bash (`python3 enums.py print|check <name>` / `cc-fuzzer enums print|check <name>`). The enum lists reproduced throughout this document are the *human-readable mirror*: when an enum changes, edit `cc_fuzzer_core/enums.py` **and** the corresponding list here so the two never drift.

## Filesystem Layout

All campaign state lives under a single root directory, conventionally `./fuzz/` relative to the project root. The orchestrator's working directory is the project root, never anywhere inside `fuzz/`.

A campaign-level `state/` tree plus per-harness bundles under `harnesses/<name>/` and a single GLOBAL `crashes/` tree. (The full per-harness layout, snapshot filename rules, and slot↔harness binding are detailed under "Multi-Harness Layout" below.) The tree lists the main files; each is documented in its own section below.

```
fuzz/
├── state/                          # campaign-level shared state
│   ├── schema-version              # plain text file, contains "v13\n"
│   ├── plan.md                     # REWRITABLE-with-archival; written by campaign-planner
│   ├── harnesses.json              # harness-set/v1, array of harness-built/v7 records
│   ├── harness-built.json          # read-only MIRROR of harnesses.json[0]
│   ├── current.json                # replaced atomically every update (cc-fuzzer-current/v2)
│   ├── findings.jsonl              # APPEND ONLY for new findings; in-place edit allowed for dedup count
│   ├── FINDINGS-REPORT-<target>.md    # REWRITABLE markdown; rewritten by /cc-fuzzer:report
│   ├── events.jsonl                # APPEND ONLY, never edited
│   ├── ledger-hook.log             # APPEND ONLY; SubagentStop ledger hook failures (plain text, optional)
│   ├── budget.json                 # replaced atomically
│   ├── cmplog-dict-<harness>-<ts>.dict  # IMMUTABLE per timestamp; cmplog runtime observations
│   ├── fuzz-config.json            # REWRITABLE; user-editable launch config (harnesses[] + fuzzer_slots[])
│   ├── fuzzers.json                # REWRITABLE; live per-slot manifest (pid, role, started_at, harness)
│   ├── nix-build-log.jsonl         # APPEND-ONLY; per-variant nix build audit (nix-build/v1)
│   ├── nix-fallback-log.jsonl      # APPEND-ONLY; backend demotion records (nix-fallback/v1)
│   ├── nix-environment-issues.json # REWRITABLE; live env-vs-commitment reconciliation (nix-environment/v1)
│   ├── nix-env.json                # REWRITABLE; session-start tool snapshot (nix-env/v1)
│   ├── header.txt                  # DERIVED VIEW; campaign-header.sh digest
│   ├── authorization.json          # OPTIONAL; operator-supplied disclosure framing
│   ├── next-directive.txt          # the orchestrator's last YOLO_NEXT directive (fallback)
│   ├── harness-corrections.jsonl   # APPEND-ONLY (harness-correction/v1)
│   ├── dropped_crashes.jsonl       # APPEND-ONLY (dropped-crash/v1)
│   ├── code-review.md              # REWRITABLE; code-review narrative
│   ├── cve-patterns.md             # REWRITABLE; CVE pattern guidance
│   ├── cve-cache -> ~/.cache/cc-fuzzer/cve/<query>/  # symlink, CVE cache
│   ├── queries.jsonl               # APPEND-ONLY; one query-run/v1 per self-authored query
│   ├── delta-sweep.json            # REWRITABLE; delta sweep checklist (delta-sweep/v1)
│   ├── cull/                       # optional cull integration (code-review-<ts>.json, feedback.jsonl)
│   ├── plugin-issues.md            # APPEND-ONLY; plugin bugs an agent found (never patched in place)
│   ├── snapshots/                  # all IMMUTABLE timestamped state lives here
│   │   ├── coverage-<harness>-<ts>.json  # IMMUTABLE once written (per-harness)
│   │   ├── gaps-<harness>-<ts>.json       # IMMUTABLE once written (per-harness)
│   │   ├── concolic-<harness>-<ts>.json   # IMMUTABLE once written (per-harness)
│   │   ├── delta-<ts>.json         # IMMUTABLE once written (on-demand, optional; campaign-level)
│   │   ├── tick-coverage-<ts>.json / tick-briefing-<ts>.json / planner-consult-<ts>.json
│   │   ├── ceiling-probe-<ts>.json / cve-context-<ts>.json / query-result-<ts>.json
│   │   ├── code-review-prescan-<ts>.json / code-review-<ts>[-w<NN>].json
│   │   └── plan-<ts>.md            # IMMUTABLE archive of prior plan.md (one per revise)
│   ├── fuzzer-<slot>.pid           # session-only, one per slot
│   ├── fuzzer-<slot>.engine        # session-only, one per slot
│   └── fuzzer-<slot>.log           # session-only, append while slot runs
│
├── findings/<id>/                  # per-finding record dir (write-gated): repro/ bundle + .verified marker
├── .trash/<ts>/                    # findings.sh remove/stale-mark staging (never hard-deleted)
├── guidance.md, docs/              # OPTIONAL operator steering read by the orchestrator
├── dictionaries/                   # OPTIONAL project-local dictionaries
├── nix-deps.nix                    # OPTIONAL Nix dependency declaration
│
├── harnesses/                      # per-harness bundles, one dir per declared harness
│   └── <name>/
│       ├── harness/                # source + binaries + build.sh + dict.txt
│       │   ├── <name>_fuzzer.cc    # harness source (or .c)
│       │   ├── <name>_fuzzer       # main fuzzer binary — symlink to /nix/store/... when build_backend=nix
│       │   ├── <name>_fuzzer_cov   # coverage-instrumented binary (symlink when nix)
│       │   ├── <name>_fuzzer_verify  # ASan-only standalone verify binary
│       │   ├── <name>_fuzzer_cmplog  # AFL++ cmplog binary (optional, AFL++ only)
│       │   ├── <name>_fuzzer_symcc   # SymCC-instrumented binary (optional)
│       │   ├── mutator.c           # custom mutator source (optional)
│       │   ├── build.sh            # project build command (build_backend=legacy or script)
│       │   ├── cov_main.c          # coverage/verify driver shim
│       │   └── dict.txt            # libFuzzer dictionary (optional)
│       ├── nix/                    # Nix derivation bundle (build_backend=nix only)
│       │   ├── manifest.json       # build manifest (written by harness-writer; read by nix-builder)
│       │   ├── common.nix          # mkCcFuzzerBinary helper (generated once, editable)
│       │   ├── fuzzer.nix          # fuzzing variant derivation
│       │   ├── coverage.nix        # coverage variant derivation
│       │   ├── verify.nix          # verify variant derivation
│       │   ├── cmplog.nix          # cmplog variant (optional)
│       │   ├── symcc.nix           # symcc variant (optional)
│       │   └── mocks/<name>.nix    # per-mock static-library derivation
│       ├── corpus/                 # per-harness active corpus; fuzzer reads from here
│       ├── corpus-quarantine/      # per-harness candidate inputs pending validation
│       └── coverage/               # per-harness llvm-cov profdata + reports
│           ├── default.profraw
│           └── default.profdata
│
└── crashes/                        # GLOBAL — a library bug is one bug regardless of source harness
    ├── new/                        # crashes pending triage; filename <harness>__<sha256>.bin
    ├── known/                      # already triaged, deduped
    │   └── <finding-id>/           # one directory per unique finding
    │       ├── repro.bin           # canonical reproducer
    │       ├── harnesses.txt       # one harness name per line (mirror of finding.harnesses[])
    │       └── duplicates/         # additional inputs hashing to this finding
    ├── flaky/                      # didn't reproduce; kept for inspection
    ├── stale/                      # rebuild-invalidated reproducers
    └── aflpp-staging/              # AFL++ output dir; crashes are hard-linked into new/
```

### Path Rules

- **Use `${FUZZ_ROOT:-fuzz}` in scripts.** Default is `fuzz/` but allow override.
- **Never use `${FUZZ_ROOT}/known-crashes/`, `out/default/crashes/`, or any other legacy path.** All crashes live under `${FUZZ_ROOT}/crashes/`.
- **Never write outside `${FUZZ_ROOT}/`** with one exception: the fuzzer process itself writes to its engine-specific output (libFuzzer to `./crash-*` in cwd, AFL++ to `${FUZZ_ROOT}/crashes/aflpp-staging/` per launch config). The detect-crashes hook hard-links these into `${FUZZ_ROOT}/crashes/new/` immediately, prefixing the staged filename with the source harness (`<harness>__<sha256>.bin`).
- **All immutable timestamped state files live in `${FUZZ_ROOT}/state/snapshots/`.** This includes `coverage-<harness>-<ts>.json`, `gaps-<harness>-<ts>.json`, and `concolic-<harness>-<ts>.json`. The orchestrator never writes timestamped files directly to `${FUZZ_ROOT}/state/`.

### Retention Policy

**Keep all snapshots.** No automatic pruning. The orchestrator and analysts only need the latest few snapshots for plateau detection and gap analysis, but the rest are preserved for forensic and trend analysis. A single long campaign may accumulate thousands of snapshot files; this is expected and acceptable. If filesystem pressure becomes an issue, the user can manually archive `${FUZZ_ROOT}/state/snapshots/` with `tar` — but no plugin script will ever delete a snapshot automatically.

## File Lifecycles

Every file in `${FUZZ_ROOT}/` falls into exactly one of these categories:

| Category | Rules |
|---|---|
| **IMMUTABLE** | Written once. Never modified, never deleted (except by `/fuzz-reset`). Examples: `coverage-<ts>.json`, `gaps-<ts>.json`, `plan-<ts>.md`. |
| **REWRITABLE** | Replaced atomically (write to `.tmp`, `mv`). Single canonical version. Examples: `harness-built.json`, `current.json`, `budget.json`. |
| **REWRITABLE-with-archival** | Replaced atomically, but the prior version is first frozen into `snapshots/` as IMMUTABLE history. The current file is canonical; the archives preserve revision history. Example: `plan.md` (archives go to `snapshots/plan-<ts>.md`). |
| **APPEND-ONLY** | Lines are added, never removed. Existing lines may be edited in-place ONLY for the specific cases enumerated in the schema below. Examples: `findings.jsonl`, `events.jsonl`. |
| **SESSION** | Created when a fuzzer process starts, deleted when it stops. Examples: `fuzzer-<slot>.pid`, `fuzzer-<slot>.log`. |

Any agent or script that violates a file's lifecycle category is a bug. The validator (`validate-state.sh`) detects most violations.

## JSON Schemas

All schemas use a `schema` field at the top level identifying the schema name and version: `"<name>/v<n>"`. Validators use this to dispatch.

### `state/schema-version` (plain text)

```
v13
```

A single line containing the framework schema version. The orchestrator reads this on session start and refuses to operate if it doesn't match the plugin's expected version.

**This plugin requires schema v13. Run `/fuzz-reset` then `/cc-fuzzer:campaign` to start fresh.** There is no migration path. Older campaigns cannot be upgraded in place.

### `state/header.txt` — DERIVED-VIEW (regenerated on demand)

A compact 10-20 line text digest of campaign state, written by `scripts/campaign-header.sh`. **Not part of the schema** — it is a *derived view*, not state of record. Callers (notably `ops-runner` and any subagent dispatch that wants shared context) read it as the first action of their protocol; if the file is missing or older than 5 minutes they regenerate it.

```
=== cc-fuzzer campaign-header / v1 / <ts> ===
campaign:    <name>           mode:    <mode>    tick:    <n>
target:      <target>         schema:  v13       version: <plugin v>
Features disabled: <comma list>          (only when a feature flag is off)

harnesses:   <count> live, <count> stale; engines: <comma list>
coverage:    <weighted_pct>% (line/branch <l/b>); last-gain at tick <n-k>
last-halt:   <reason or "—">

authorization:                           (omitted while disclosure_reporting is off)
  ownership: <target_ownership>
  disclosure: <disclosure_intent>
  framing: <demo_framing>

open candidates: <count>; top 1–3:
  - <id> <oracle_kind> <severity> — <one-line description>
  - ...

findings (promoted): <count>; recent 1–3:
  - <id> <oracle_kind> <severity> — <one-line description>
```

Inputs: `current.json` (campaign meta, tick, coverage), `findings.jsonl` (promoted slice), `fuzz-config.json:yolo` (mode), and optionally `authorization.json` (disclosure framing). The authorization block defaults to `disclosure: "responsible-disclosure research"`, `framing: "PoC demonstration for maintainer-facing reproducer bundle"`, and an `ownership: "<not declared — …>"` placeholder when `authorization.json` is missing. See `fuzz/state/authorization.json.example` for the populate-this template.

The header is purely informational. It is not validated. If `current.json` is missing (no campaign yet), the script prints a minimal "no campaign initialized" digest and exits 0.

### `state/authorization.json` — OPTIONAL (operator-supplied disclosure framing)

Schema: free-form (no `schema` field required). Operator-supplied context for any campaign that involves a real target, surfaced into the `campaign-header.sh` digest so every subagent sees consistent disclosure framing. Used by `poc-builder` and `crash-triager` when characterizing impact.

Recommended fields (all optional, all strings):

- `target_ownership` — who owns / controls the target (your org, your lab, an authorized OSS maintainer, etc.)
- `disclosure_intent` — default `"responsible-disclosure research"`
- `demo_framing` — default `"PoC demonstration for maintainer-facing reproducer bundle"`
- `scope_limits` — any boundaries (e.g. `"only local-loopback validation, no remote IPs"`)
- `contact` — maintainer email / security contact for the disclosure

Templates: `templates/authorization.json.example` (ships with the plugin and the core package) is copied by `campaign-init.sh` to `fuzz/state/authorization.json.example` (never overwriting, and not while `disclosure_reporting` is off); copy it to `authorization.json` and fill it in. `templates/authorization.json` carries the same fields. `campaign-header.sh` reads `target_ownership`, `disclosure_intent` and `demo_framing`; it neither reads nor asks for the file while the `disclosure_reporting` feature is off.

### `state/nix-env.json` — REWRITABLE (session-start snapshot)

```json
{
  "schema": "nix-env/v1",
  "captured_at": 1779100000,
  "in_nix_shell": true,
  "cc_fuzzer_fhs": true,
  "flake_rev": "abc123...",
  "path": "/nix/store/...-clang/bin:/nix/store/.../bin:...",
  "tools": {
    "clang":         "/nix/store/.../bin/clang",
    "symcc":         "/nix/store/.../bin/symcc",
    "afl-fuzz":      "/nix/store/.../bin/afl-fuzz",
    "llvm-cov":      "/nix/store/.../bin/llvm-cov",
    "llvm-profdata": "/nix/store/.../bin/llvm-profdata",
    "...":           "..."
  },
  "env": {
    "PKG_CONFIG_PATH":   "...",
    "LD_LIBRARY_PATH":   "...",
    "CMAKE_PREFIX_PATH": "...",
    "C_INCLUDE_PATH":    "...",
    "CPLUS_INCLUDE_PATH":"...",
    "NIX_LDFLAGS":       "...",
    "NIX_CFLAGS_COMPILE":"..."
  }
}
```

Written by `scripts/capture-nix-env.sh`, invoked once per session by the `env-check.sh` SessionStart hook (only when `fuzz/` exists in cwd). Consumed by `scripts/_lib/nix-tools.sh` — agents and scripts call `nix_tool <name>` to get an absolute path for a Nix-provisioned tool without grepping `/nix/store`.

**Required fields**: schema, captured_at, in_nix_shell, cc_fuzzer_fhs, flake_rev, path, tools, env.

**`tools` map**: every key is a curated tool name from the capture script's `TOOLS_LIST`. Values are absolute paths from `PATH` resolution at capture time, or `""` when the tool wasn't on `PATH`. An empty value is not an error — it just means that tool isn't part of the current environment (e.g. `symcc` will be empty outside the cc-fuzzer Nix dev shell, in which case concolic-executor work cannot run).

**`cc_fuzzer_fhs`**: `true` when `CC_FUZZER_FHS=1` was set by the flake's profile block — the load-bearing marker that distinguishes "user is in our pinned dev shell" from "user is in some other shell that happens to have IN_NIX_SHELL set."

**Freshness**: rewritten on every session start. Scripts that consume it after a `nix develop` re-entry should not need to re-run capture manually — the next session start picks up the new environment.

### `state/plan.md` — REWRITABLE-with-archival (campaign plan)

Human-readable Markdown campaign plan produced by the `campaign-planner` subagent. Two write paths:

- **Fresh** (COLD start): plan.md does not yet exist; planner composes it from scratch.
- **Revise** (mid-campaign, user-triggered via `/fuzz-plan`): plan.md already exists; planner reads it plus the live campaign state (`current.json`, latest gap report, `findings.jsonl`, recent coverage snapshots), archives the existing plan to `fuzz/state/snapshots/plan-{ts}.md` (IMMUTABLE), then writes a revised plan that folds in what the campaign has learned. Harness-locked decisions (`fuzzing_mode`, sanitizers, `entry_function`, `cmplog_enabled`) cannot change in revise mode; the planner restates them verbatim from `harness-built.json`. If empirical state suggests one of them should change, the planner says so explicitly and recommends `/cc-fuzzer:campaign --reset`.

There is no JSON schema — this is freeform Markdown. The plan has a required `## Targets` section enumerating the campaign's harnesses, with one H3 block per harness; campaign-level `## Plateau & Dispatch` and `## References` stay at top level. The full structure (the per-harness `#### Harness` / `#### Seed Strategy` / `#### Dictionaries` / `#### Concolic Strategy` / `#### Coverage Targets` / `#### Out-of-Scope` subsections) is documented under "Plan Structure" in the Multi-Harness Layout section. Specialists `grep` for their own subsection under the targeted harness and fall back to defaults if missing.

**Required in revise mode only**: `## Campaign Status & Revisions` (top level, placed immediately after `## Targets`). Three subsections: `### Status snapshot`, `### Lessons learned`, `### Revisions in this plan`. Closes with a "Harness-locked decisions" verbatim block sourced from `harness-built.json` / `harnesses.json`.

**Optional H2 sections** (include only if relevant): `## Delta Range`, `## Mutator Notes`, `## Known Caveats`.

**Writer**: `campaign-planner` (Opus). Writes fresh at COLD; rewrites on each user-triggered `/fuzz-plan` mid-campaign. Always archives the prior plan before replacing.

**Readers**: `harness-writer`, `seed-generator`, `coverage-analyst`, `concolic-executor`, `reporting-agent` — each reads its own subsections under the targeted harness.

**Lifecycle**: REWRITABLE — replaced atomically (`.tmp` → `mv`). Each prior version is preserved in `fuzz/state/snapshots/plan-{ts}.md` (IMMUTABLE). May be deleted only by `/fuzz-reset`. The `fuzz-orchestrator` does **not** read `plan.md` on WARM ticks — the dispatched specialists read it themselves on demand.

### `state/snapshots/plan-<ts>.md` — IMMUTABLE (plan archive)

Frozen copy of a prior `plan.md`, made by `campaign-planner` immediately before a revise-mode rewrite. The `<ts>` is the Unix timestamp at archival time and must be unique within the directory. These archives are read-only history; they enable `diff fuzz/state/snapshots/plan-<earlier>.md fuzz/state/plan.md` to inspect how the campaign's strategy evolved.

Lifecycle: IMMUTABLE once written. Never modified, never deleted (except by `/fuzz-reset`). The file itself is freeform Markdown matching whatever version of `plan.md` it captures.

### `state/harness-built.json` — REWRITABLE (read-only mirror of `harnesses.json[0]`)

The canonical per-harness record is **`harness-built/v7`** (defined in full, incl. the `name` / `build_backend` / `nix` fields and the nix sub-object, under "Nix Build Backend" below). Every entry in `harnesses.json:harnesses[]` is a `harness-built/v7`; `state/harness-built.json` is a read-only mirror of `harnesses[0]` so single-record readers have one stable path. The field reference below documents the shared body those records carry.

```json
{
  "schema": "harness-built/v7",
  "name": "parser",
  "build_backend": "nix",
  "harness_source": "fuzz/harnesses/parser/harness/parser_fuzzer.cc",
  "harness_binary": "fuzz/harnesses/parser/harness/parser_fuzzer",
  "coverage_binary": "fuzz/harnesses/parser/harness/parser_fuzzer_cov",
  "verify_binary": "fuzz/harnesses/parser/harness/parser_fuzzer_verify",
  "coverage_tracking": true,
  "cmplog_binary": "fuzz/harnesses/parser/harness/parser_fuzzer_cmplog",
  "cmplog_enabled": true,
  "symcc_binary": "fuzz/harnesses/parser/harness/parser_fuzzer_symcc",
  "mutator_source": "fuzz/harnesses/parser/harness/mutator.c",
  "build_script": "fuzz/harnesses/parser/harness/build.sh",
  "dict_files": [
    "fuzz/dictionaries/my-grammar.dict",
    "/path/to/plugin/dictionaries/utf-edge-cases.dict"
  ],
  "entry_function": "<target_function>",
  "input_encoding": "passthrough",
  "sanitizers": ["address", "undefined", "fuzzer"],
  "fuzzing_mode": "in_process",
  "target_source": "/abs/path/to/target/source.c",
  "target_source_hash": "<first 16 chars sha256>",
  "build_command_hash": "<first 16 chars sha256>",
  "harness_attempts": 1,
  "built_at": "2026-05-04T13:42:00Z",
  "nix": { "...see Nix Build Backend..." }
}
```

**Required**: schema, name, build_backend, harness_source, harness_binary, build_script, entry_function, target_source, target_source_hash, build_command_hash, built_at, coverage_tracking, cmplog_enabled, fuzzing_mode. (`nix` is required when `build_backend == "nix"`, forbidden when `legacy`.)
**Required when `coverage_tracking: true`**: coverage_binary.
**Required when `coverage_tracking: false`**: coverage_disabled_reason (string explaining why coverage was disabled — e.g. "user opted out via --no-coverage" or "build failed - see fuzz/state/coverage-build-failed.log").
**Required when `cmplog_enabled: true`**: cmplog_binary (must be an executable path). Setting `cmplog_enabled: true` with no binary is a validation error; setting it true with a non-executable binary is a warning (run-fuzzer.sh will continue without `-c`).
**Required when `cmplog_enabled: false`**: cmplog_disabled_reason (string explaining why cmplog was disabled — typical values: `"afl-clang-fast not in PATH; install AFL++ to enable Redqueen-style input-to-state"`, `"engine is libFuzzer; cmplog is AFL++-only"`).
**Optional** (set to `null`/empty/omitted): verify_binary, symcc_binary, mutator_source, dict_files (default `[]`), oracle (default: crash oracle — see below).

**Oracle config** (additive-optional, oracle-driven fuzzing): when the harness compiles in a logic oracle, `harness-writer` records the choice so the planner, triager, and reporter can read it. Written via `write-harness-built.sh --oracle-config '<json>'`.

```json
"oracle": {
  "type": "roundtrip",
  "property_id": "json_roundtrip",
  "functions": {"consumer": "json_parse", "producer": "json_serialize"},
  "comparison": "normalized_serialization_equal",
  "reference": null,
  "execution": "in_process"
}
```

`type` ∈ `crash | invariant | roundtrip | differential | metamorphic` (absent ⇒ `crash`). For `differential`: `reference` names the second implementation and `execution` ∈ `subprocess | in_process` (default `subprocess`). For `metamorphic`: `transform` names the semantics-preserving transform applied (e.g. `insignificant_whitespace`, `field_reorder`). A stateful-sequence harness additionally sets `"stateful": true` and `"operations": [...]` (the op vocabulary). The crash oracle is always additionally active — logic oracles are layered on top of sanitizers, never instead of them.
**Allowed values**:
- `input_encoding`: one of `passthrough | fdp | length_prefixed_records | custom`
- `sanitizers`: subset of `address | undefined | memory | thread | fuzzer | leak | integer | implicit-conversion` (the last two = the opt-in UBSan integer suite — see "UBSan integer/implicit-conversion suite")
- `coverage_tracking`: boolean. When true, `coverage_binary` is required and must be a separate `-fprofile-instr-generate -fcoverage-mapping` build (no `-fsanitize=fuzzer`).
- `coverage_dso`: optional array of absolute paths to instrumented shared objects (`.so`) whose coverage mapping `llvm-cov` must also read — the coverage data for a monolithic build (or any harness linking a Nix-built instrumented lib) lives in the DSO, not the harness binary. `snapshot-coverage.sh` passes each as `-object`. Set by monolithic `nix-build.sh` or `write-harness-built.sh --coverage-dso <path>`. Absent/empty for self-contained harnesses.
- `cmplog_enabled`: boolean. When true, `cmplog_binary` must point at a separate `AFL_LLVM_CMPLOG=1 afl-clang-fast` build with no sanitizers. cmplog is AFL++-only; libFuzzer campaigns always have `cmplog_enabled: false`.
- `fuzzing_mode`: one of `in_process | process_based`. `in_process` (default) means the harness defines `LLVMFuzzerTestOneInput` and calls the target library directly (standard libFuzzer mode, or AFL++ persistent mode with `__AFL_LOOP`). `process_based` means the target is a CLI binary that the harness invokes per-input via `fork`/`exec`, writing the input to a temp file passed as `argv[1]` (libFuzzer fork-mode shim), or via AFL++ `@@` placeholder. When `process_based` and the engine is AFL++, `harness_binary` may be the target binary itself.
- `verify_binary`: path to the ASan-only standalone binary (`-fsanitize=address,undefined`, no `-fsanitize=fuzzer`, uses `cov_main.c` shim). Built by harness-writer in COLD mode. Used by crash-triager for Stage 2 cross-verification to filter harness artifacts. `null` means the build was not attempted or failed (see `fuzz/state/verify-build-failed.log`).
- `dict_files`: array of paths to libFuzzer-format dictionary files. Both project-local (`fuzz/dictionaries/`) and plugin-bundled (absolute paths under `${CLAUDE_PLUGIN_ROOT}/dictionaries/`) are accepted.
- `name`: per-harness identifier, unique within the campaign, matching `^[a-z0-9][a-z0-9_-]{0,31}$`. Referenced from `fuzz-config.json:fuzzer_slots[].harness`, snapshot filename prefixes, finding records, and per-harness paths.
- `build_backend`: one of `nix | legacy | script | clang | oss-fuzz` (see "Nix Build Backend" for `nix`, and docs/EMBEDDING.md §7 for the spec-driven builders). Set on first build only; thereafter immutable except via `harness-set.sh fallback-backend` / `promote-to-nix`.

### `state/current.json` — REWRITABLE

The single file the orchestrator reads on warm ticks. Schema is **`cc-fuzzer-current/v2`** — per-harness state under `harnesses[]`, plus one campaign-level `recommendation` naming the `active_harness` to act on this tick. The full per-harness example and the field-by-field reference are under "`state/current.json` — `current/v2`" in the Multi-Harness Layout section below. This section documents the per-tick decision blocks (`recommendation`, `yolo_state`, `consult_state`) that ride on top of it.

```json
{
  "schema": "cc-fuzzer-current/v2",
  "now": 1714789234,
  "tick_number": 14,
  "active_harness": "parser",
  "harnesses": [
    { "name": "parser", "harness": {...}, "coverage": {...}, "fuzzer_stats": {...}, "gaps": {...}, "recommendation": {...} }
  ],
  "fuzzers": [
    {"slot": "parser-main", "harness": "parser", "engine": "libfuzzer", "pid": "13014", "running": true, "started_at": "2026-05-14T08:00:00Z", "restart_count": 0}
  ],
  "findings": {
    "unique_count": 2,
    "file": "fuzz/state/findings.jsonl",
    "by_harness": {"parser": 2}
  },
  "recommendation": {
    "branch": "concolic",
    "reason": "plateau on parser, 2 concolic-eligible gaps, SymCC available",
    "harness": "parser"
  },
  "last_report_at": 1714789999
}
```

**`recommendation.branch` allowed values** (mirror of `enums.py` `REC_BRANCHES`): `sleep | restart_fuzzer | fix_instrumentation | triage | analyze_gaps | reanalyze_gaps | generate_seeds | concolic | mutator | query | stop`.

**Optional fields**: `last_report_at` (integer unix timestamp, set by reporting-agent after writing `FINDINGS-REPORT-<target>.md`).

**`yolo_state` block** — computed by `update-current.sh` from `fuzz-config.json:yolo` + campaign signals (coverage roundups, spend from the events.jsonl `agent_call` ledger, findings.jsonl). Drives the end-of-tick decision: the orchestrator (a subagent) reads it and emits a `YOLO_NEXT:` directive; inside the self-paced `/loop /cc-fuzzer:tick` that `/cc-fuzzer:yolo on` starts, the main-thread tick skill turns that into the `ScheduleWakeup` that sets the next iteration (the orchestrator never calls `ScheduleWakeup` itself — a subagent's wakeup can't re-fire the main conversation):
```json
"yolo_state": {
  "active": true,
  "enabled_at_tick": 42,
  "enabled_at_ts":   1779200000,
  "ticks_since_enable":      3,
  "tick_quota_used":         3,
  "tick_quota_remaining":    21,
  "estimated_cost_usd":          0.42,
  "cost_quota_remaining_usd":    9.58,
  "consecutive_no_progress_ticks": 0,
  "new_findings_last_interval":    0,
  "halt_conditions": {
    "tick_cap":     false,
    "cost_cap":     false,
    "no_progress":  false,
    "crash_storm":  false
  },
  "halt_triggered":   false,
  "halt_reason":      null,
  "interval_seconds": 1800,
  "evaluation": {
    "mode": "hybrid",
    "aggressiveness": "balanced",
    "cost": {
      "total_usd": 0.42, "opus_usd": 0.10, "opus_calls": 1,
      "fraction_of_cap": 0.042, "posture": "normal", "soft_cost_fraction": 0.6, "cost_cap_enabled": true
    },
    "agent_ledger": {
      "concolic-executor": {"dispatches": 3, "consecutive_unproductive": 2, "suppressed": true}
    },
    "suppressed_agents": ["concolic-executor"],
    "progress": {"fuzzer_self_climbing": true, "ticks_since_coverage_gain": 0, "consecutive_waits": 0},
    "suggested_disposition": "wait",
    "suggested_wait_seconds": 1800,
    "redundancy_threshold": 2,
    "rationale": "fuzzer still climbing; let it run",
    "toolbox": {
      "non_exhaustive": true,
      "note": "Floor, not ceiling: also reason creatively beyond these; fold in `references`.",
      "eligible_levers": [
        {"lever": "harness_extend", "agent": "harness-writer", "evidence": "for_harness=2 (also check uncovered CVE hotspots)", "cost_tier": "standard", "idle_ticks": 6, "suppressed": false, "affordable": true},
        {"lever": "poc_build", "agent": "poc-builder", "evidence": "1 confirmed finding(s) without an exploit bundle", "cost_tier": "deep", "idle_ticks": 9, "suppressed": false, "affordable": true}
      ],
      "eligible_count": 2,
      "ranked_levers": ["poc_build", "harness_extend"],
      "top_lever": "poc_build",
      "neglected_levers": ["harness_extend", "poc_build"],
      "recent_lever_families": ["seedgen", "seedgen", "concolic", "seedgen"],
      "distinct_recent_families": 2,
      "tunnel_vision": false,
      "suggested_lever": null,
      "references": {
        "guidance_md": {"path": "fuzz/guidance.md", "mtime": 1779200000, "changed_since_enable": false},
        "docs": [{"path": "fuzz/docs/protocol.md", "mtime": 1779190000}],
        "changed_recently": false
      }
    },
    "ceiling_probe": {
      "schema": "ceiling-probe/v1",
      "harness": "transport-auth",
      "plateau_active": true,
      "ladder_stage": 1,
      "is_real_ceiling": false,
      "ticks_since_gain": 10,
      "plateau_escalate_ticks": 8,
      "structural_candidates": [
        {"function": "auth_verify_server", "file": "src/transport-auth.c",
         "why": "gap_harness_action", "suggested_action": "entry_swap",
         "proposed_entry": "auth_verify_server", "mock_target": null,
         "engine_recommendation": null, "source_ref": "g004"}
      ],
      "untried_candidates": ["…subset of structural_candidates not yet attempted…"],
      "recommended_structural": {"suggested_action": "entry_swap", "proposed_entry": "auth_verify_server", "why": "gap_harness_action"},
      "attempted_since_plateau": [],
      "consult_since_plateau": false,
      "engine_fit": {"current_engine": "libfuzzer", "cmplog_active": false, "redqueen_favoured_gaps": 4, "gap_mix_favors": "redqueen", "recommendation": "add_aflpp_cmplog_slot", "rationale": "4 checksum/format-barrier gap(s); engine libfuzzer, cmplog off"},
      "dead_count": 5,
      "summary": "plateau 10 ticks: 1 untried structural move(s); next = entry_swap → auth_verify_server"
    }
  }
}
```
When `active=false` the orchestrator treats yolo as off (other fields may be absent). When `halt_triggered=true` the orchestrator MUST NOT schedule the next wake; instead it runs `scripts/yolo-state.sh disable --reason "<halt_reason>"` and surfaces the reason in the tick output.

#### The `YOLO_NEXT:` next-action directive (control-flow contract)

The main-thread skills run no Bash themselves (they hand shell work to `ops-runner`, which also keeps them working under the optional, opt-in ctxctl plugin, whose allowlist is `Agent / Skill / TodoWrite / AskUserQuestion / ExitPlanMode / ScheduleWakeup`), and **no cc-fuzzer agent carries `Agent`/`Task` in its `tools:` line, so no cc-fuzzer subagent spawns another.** That is a design choice, not a platform limit (Claude Code lets a subagent whose `tools` include `Agent` spawn nested subagents, up to three layers by default): decision agents stay cheap and deterministic, and every dispatch is visible in one place. The **main thread is therefore the only context that dispatches a specialist.** Consequently the orchestrator **cannot delegate**; it can only DECIDE and emit a single next-action directive as the **literal last non-blank line of its return**. The main-thread loop skill (`tick` / `yolo` / `campaign` / `resume-campaign`) parses that line and performs the action, then re-enters the loop. The same directive shape is produced deterministically by `scripts/yolo-route.sh` for fully-state-determined moves (the COLD/RESUME setup chain and WARM no-judgment cases), and read back from `state/next-directive.txt` by `yolo-route.sh read-directive` as a truncation fallback.

One directive == one line. Vocabulary:

| Directive | Main-thread action |
|---|---|
| `YOLO_NEXT: dispatch agent=<agent-type> args="<args>" reason="<why>"` | Dispatch the named specialist subagent via `Agent(subagent_type: "<agent-type>", prompt: "<args + campaign root>")`. The COLD setup chain is a sequence of these (campaign-planner → harness-writer → seed-generator), one per loop step. |
| `YOLO_NEXT: run script="<script + args>" reason="<why>"` | Dispatch `ops-runner` to run the named bash lever (e.g. `run-fuzzer.sh`, `snapshot-coverage.sh`). ops-runner returns its output; the loop re-enters. |
| `YOLO_NEXT: schedule delay=<n> prompt=<p> reason="<why>"` | Inside the YOLO self-paced `/loop` (started by `/cc-fuzzer:yolo on`): `ScheduleWakeup(delaySeconds=<n>, prompt=<the loop's prompt>, reason="<why>")` — sets the next iteration (delay clamped to [60, 3600]). On a manual tick outside a loop, report the delay and stop. |
| `YOLO_NEXT: orchestrator reason="<why>"` | Dispatch the `fuzz-orchestrator` subagent for a decision (WARM ticks; unclassifiable state). |
| `YOLO_NEXT: halt reason="<why>"` | A hard halt fired (orchestrator already disabled YOLO). Do **not** chain — end the loop with `ScheduleWakeup(stop: true)`. |
| `YOLO_NEXT: done reason="<why>"` | A COLD/RESUME setup step finished and there is nothing to chain right now (the next loop entry re-evaluates). Stop; do not `ScheduleWakeup`. |
| `YOLO_NEXT: inactive` | YOLO is off. Do **not** chain. |

The orchestrator never calls `ScheduleWakeup` (a subagent's wakeup can't re-fire the main conversation) and never calls `Agent` (it has no such tool). It only emits the directive; the main thread executes it.

**`evaluation`** (computed by `cc_fuzzer_core/state/yolo_evaluate.py`) is the **advisory** dynamic-YOLO signal block — it never halts (the hard caps above own that). `posture` ∈ {`normal`, `throttle`, `halt`} engages Opus-throttling at `soft_cost_fraction` of `max_cost_usd` (unless `cost_cap_enabled` is `false`, in which case cost is not a constraint at all — posture stays `normal`, and the hard cost halt in `compute_yolo_state` is suppressed too). `agent_ledger[agent].suppressed` flags an agent that has been dispatched `≥ redundancy_threshold` times with no result (concolic → 0 inputs promoted; coverage agents → no weighted-coverage gain; triager → no new finding). `suggested_disposition` ∈ {`wait`, `act`, `consult`} and `suggested_wait_seconds` (adaptive backoff) are recommendations; how strictly the orchestrator follows them depends on `mode` (see the `yolo` config block). `aggressiveness` ∈ {`conservative`, `balanced`, `aggressive`} (defaults from `mode`; overridable) shapes the disposition: under `aggressive` a self-climbing fuzzer no longer forces `wait`, an empty/`sleep` gap-branch becomes `act` ("pursue strategic toolbox"), and `suggested_wait_seconds` does not compound across consecutive waits.

**`toolbox`** (computed by `cc_fuzzer_core/state/toolbox.py`) is the **materialized lever board** — the whole known orchestrator toolbox computed deterministically each tick so the model doesn't tunnel-vision on the gap-closing agents the recommendation engine happens to surface. `eligible_levers[]` lists every actionable lever (`lever`, `agent`, `evidence`, `cost_tier` ∈ {none, fast, standard, deep} — the model tiers of `cc_fuzzer_core/data/models.json`, `none` for a deterministic lever that dispatches no model; an agent-backed lever takes its agent's tier, `idle_ticks`, `suppressed`, `affordable` [= not (`throttle` ∧ deep)]); ineligible levers are omitted to keep the block compact (`eligible_count` is the total). **`ranked_levers[]`** is those eligible levers ordered high→low by priority, and **`top_lever`** is the single highest-priority affordable, non-suppressed pick — the orchestrator's concrete default action every tick (populated whenever anything is eligible, unlike `suggested_lever` which only fires on neglect/tunnel). `neglected_levers[]` are eligible+affordable levers idle ≥3 ticks (opus levers drop out under `posture: throttle`). `tunnel_vision` is true when the last ≥3 *act* ticks rode ≤1 distinct lever family while ≥2 levers (or ≥1 neglected lever) were eligible; `suggested_lever` is the highest-priority neglected lever, and under `aggressive` the disposition is steered to `act` on it (or to `consult` if none is affordable). **`non_exhaustive` is always `true`**: the board is a floor, not a ceiling — it captures only deterministically-detectable moves. `references` reports operator steering (`fuzz/guidance.md`, `fuzz/docs/*`) with `changed_recently`, so the orchestrator re-reads it and pursues moves the catalog can't express. The lever set maps to the Action menu in `agents/fuzz-orchestrator.md`: instrumentation, coverage_reanalysis, seedgen, concolic, mutator, dictionary, harness_extend, **harness_rewrite, harness_new, mock_env, engine_swap** (the plateau-breaking levers, lit by the ceiling probe's `structural_candidates`/`engine_fit`), cve_refresh, code_review, verification_fill, poc_build, poc_upgrade, plan_revise, slot_engine.

**`ceiling_probe`** (computed by `cc_fuzzer_core/state/ceiling.py`; present **only under `self_loop`/`aggressive`**, so guided/balanced `evaluation` output is unchanged) is the deterministic "is this a real coverage ceiling?" verdict that governs whether a plateau may halt. It cross-references the latest coverage snapshot's uncovered functions against gap `harness_action`s, code-review findings, CVE hotspots, and engine/gap-mix fit (`engine_fit`), minus anything tagged `dead`, to produce `structural_candidates[]` (each a concrete reshape: `entry_swap`/`new_harness`/`mock`/`driver`/`extend`/`engine_swap` with `proposed_entry`/`mock_target`). `ladder_stage` is the single source of truth for the **escalation ladder** that both the disposition layer and the halt gate read: **0** normal (climbing, or flat < `plateau_escalate_ticks`); **1** escalate (an untried `recommended_structural` exists → disposition `act`); **2** pre-halt consult (candidates attempted, no consult yet → disposition `consult`); **3** honest halt (consult ran, still flat → the `no_progress` halt is now permitted). `is_real_ceiling` is true only at stage 3. The full block is also written to `state/snapshots/ceiling-probe-<ts>.json` by `scripts/ceiling-probe.sh` for the pre-halt consult briefing.

**`consult_state` block** — signals whether a strategic check-in is due this tick:
```json
"consult_state": {
  "last_consult_ts": 1779099000,
  "last_consult_tick": 37,
  "ticks_since_last_consult": 5,
  "due": true,
  "trigger": "scheduled" | "coverage_stall" | null,
  "consult_every_n": 5
}
```
Computed by `update-current.sh` from the latest `planner-consult-*.json`, `tick-coverage-*.json` history, and `fuzz-config.json:tick.*` settings. The orchestrator reads `due` + `trigger` to decide whether to dispatch `planner-consult` for this tick.

**Slot / fuzzer accounting**:
- `fuzzers` is the canonical per-slot status array. Every running slot appears here with its current pid + liveness and its bound `harness`.
- Per-harness `fuzzer_stats` (under `harnesses[*]`) is **aggregated across that harness's slots** when multiple are running. The orchestrator's recommendation logic doesn't distinguish slot ownership within a harness; if any single slot finds a new crash, `new_crashes_since_previous` reflects that, and triage runs once for the combined crash set.
- `recommendation.branch="restart_fuzzer"` fires for a harness only when *all* its slots are dead. Per-slot restarts happen invisibly via `check-slot-liveness.sh` and never reach the recommendation field.

The orchestrator dispatches based on the top-level `recommendation` (`branch` + `harness`) exactly.

### `state/fuzz-config.json` — REWRITABLE (user-editable)

Schema: **`fuzz-config/v3`**. The user-editable launch config: it declares the campaign's `harnesses[]` and the `fuzzer_slots[]` that run against them. The full required/cross-reference rules and the `harnesses[]` shape are under "`state/fuzz-config.json` — `fuzz-config/v3`" in the Multi-Harness Layout section below; this section documents the per-slot fields and the optional `tick` / `cve` / `code_review` / `yolo` / `models` / `features` blocks.

```json
{
  "schema": "fuzz-config/v3",
  "fuzz_forks": 2,
  "harnesses": [
    {"name": "parser", "entry_function": "parse_extended_chunk"}
  ],
  "fuzzer_slots": [
    {"slot": "parser-main",    "harness": "parser", "engine": "libfuzzer"},
    {"slot": "parser-explore", "harness": "parser", "engine": "aflpp", "role": "secondary", "afl_power_schedule": "explore"},
    {"slot": "parser-fast",    "harness": "parser", "engine": "aflpp", "role": "secondary", "afl_power_schedule": "fast"}
  ]
}
```

**Required**: `schema`, `fuzz_forks`, `harnesses` (non-empty; each entry has `name` + `entry_function`), `fuzzer_slots`. Every `fuzzer_slots[].harness` must reference an existing `harnesses[].name`.

**Per-slot fields**:
- `slot` (required, kebab-case) — unique identifier within this campaign. Must match `^[a-z0-9-]{1,32}$`. Used in file names (`fuzzer-<slot>.pid`) and the manifest.
- `harness` (required) — the `harnesses[].name` this slot fuzzes. The (slot, harness) tuple is the unit of liveness, stats attribution, and crash provenance.
- `engine` (required) — one of `libfuzzer | aflpp`.
- `role` (optional, AFL++ only) — one of `master | secondary`. AFL++ multi-fuzzer requires exactly one master per shared-corpus campaign; secondaries pull from the master's queue. Default `null` (single-instance AFL++ run).
- `afl_power_schedule` (optional, AFL++ only) — one of `explore | exploit | fast | coe | quad | lin | seek | rare`. Maps to AFL++'s `-p` flag.
- `libfuzzer_forks` (optional, libFuzzer only) — overrides the top-level `fuzz_forks` for this slot. Useful when one slot should be single-process while another uses fork-mode.
- `timeout_ms` (optional) — per-input timeout passed to the engine. AFL: maps to `-t <ms>+` (the `+` instructs AFL to skip-on-timeout during dry-run rather than abort — without this, slow-start `process_based` harnesses can't get past AFL's calibration phase). libFuzzer: maps to `-timeout=<sec>` (rounded up from ms). **Default**: `5000` when `engine=aflpp` AND the bound harness's `fuzzing_mode=process_based`; `1000` otherwise. The auto-default exists specifically because `process_based` targets (CLI fork-exec, daemon startup, init-heavy libs) routinely exceed AFL's 1000 ms default dry-run timeout and AFL would otherwise refuse to launch the secondary. Override per-slot when the target's per-input wall time is materially different.

**`tick` block** (optional) — controls strategic check-in cadence:
```json
"tick": {
  "consult_every_n": 5,
  "consult_on_coverage_stall": true
}
```
- `consult_every_n` — every Nth WARM tick, the orchestrator writes a briefing and dispatches `planner-consult` (default 5).
- `consult_on_coverage_stall` — when true (default), additionally forces a consult any tick where the overall `weighted_pct` has not increased across the last 5 tick-coverage roundups.

**`cve` block** (optional) — controls the CVE intelligence layer:
```json
"cve": {
  "enabled": true,
  "query": "libxml2",
  "version_hint": "2.11",
  "cache_ttl_days": 30,
  "max_cves": 200,
  "fetch_timeout_seconds": 300,
  "github_token_env": "GITHUB_TOKEN",
  "include_pocs_as_seeds": true,
  "promote_tier_b": false,
  "poc_size_cap_bytes": 5242880
}
```
- `enabled` — a legacy alias for the `advisory_lookup` feature flag (see the `features` block): `false` turns CVE intel off everywhere, not just the `cve_refresh` lever. A `features.advisory_lookup` value or `$CC_FUZZER_FEATURES` wins over it.
- `query` — NVD keyword (required when `enabled: true`). No auto-detect; if absent at COLD, the orchestrator prompts the user.
- `include_pocs_as_seeds` — when true (default), Tier-A PoC blobs are auto-promoted to `fuzz/harnesses/<name>/corpus/cve_<id>.<ext>` after passing `check-seed-safety.sh`.
- `promote_tier_b` — when true, Tier-B blob PoCs are also promotion-eligible. Default false (recognised-security-org sources are retained as reference, not auto-fed to the fuzzer).
- `poc_size_cap_bytes` — hard cap on any PoC artifact fetch (default 5 MiB; oversized fetches are skipped).
- See `scripts/_lib/cve_poc_trust.py` for the A/B/C trust-tier rules.

**`code_review` block** (optional) — three-tier static review of the target source:
```json
"code_review": {
  "enabled": true,
  "default_tier": "sonnet",
  "scan_paths": null,
  "excluded_paths": ["tests/", "docs/", "examples/", "third_party/", "vendor/"],
  "max_functions_to_review": 50,
  "refresh_on_source_hash_change": true,
  "deep_pass_cost_cap_usd": 3.0,
  "sast": { "mode": "auto", "codeql_db": null }
}
```
- `default_tier` — `"prescan"` | `"sonnet"` | `"opus"`. Sonnet is the recommended default ($0.20–$0.50 per run).
- `scan_paths` — explicit override. When `null`, auto-detect from `harness-built.json:target_source`.
- `excluded_paths` — list of path fragments to skip during the prescan. The defaults exclude tests, docs, examples, vendor trees, build outputs.
- `max_functions_to_review` — Tier-2 caps. Top-N from the prescan are reviewed.
- `deep_pass_cost_cap_usd` — hard cap on the Tier-3 Opus pass; refuses to start if the estimate exceeds.
- `sast` — Tier-1 external static-analysis signal (semgrep, optional CodeQL). `mode` ∈ `off | auto | on` (default `auto`: run whatever analyzer is on PATH, self-skip with a recorded reason otherwise). May also be a bare bool (`true`→auto, `false`→off). `codeql_db` is the path to a PREBUILT CodeQL database; CodeQL is skipped unless set (the prescan never builds a DB implicitly). The bundled `rules/semgrep` pack (TOCTOU + C/C++ memory) is the offline default — auto-discovered from every local `rules/*` subdir with rule files, and not integrity-tracked (rule content is externally sourced). CLI `--sast-rules` appends extra sources: each is either a local rule dir or an explicit semgrep **registry ref** pulled on demand (`p/trailofbits`, other `p/…`/`r/…` shorthands, or an `http(s)://` URL; needs network). Each source runs in an isolated pass. semgrep's `--config auto` is unsupported (it requires telemetry, kept disabled for privacy); an `auto` spec is skipped with a note. Attributed findings bump the enclosing function's suspicion score (see `code-review-prescan/v1` `sast` block).

Toggled via `/fuzz-review [--no-deep] [--refresh] [--delta] [--sweep]`. Auto-runs at COLD between `cve-context-build` and `campaign-planner`; never auto-runs on WARM ticks (deliberate one-time-ish cost).

**`yolo` block** (optional, **off by default**) — config for the self-driving loop (`/cc-fuzzer:yolo on` runs a tick and starts a self-paced `/loop /cc-fuzzer:tick`; each iteration sets the next with `ScheduleWakeup`):
```json
"yolo": {
  "enabled": true,
  "mode": "hybrid",
  "aggressiveness": "balanced",
  "interval_seconds": 1800,
  "max_ticks": 24,
  "max_cost_usd": 10.0,
  "stop_on_no_progress_ticks": 30,
  "plateau_escalate_ticks": 8,
  "crash_storm_threshold": 10,
  "redundancy_threshold": 2,
  "soft_cost_fraction": 0.6,
  "cost_cap_enabled": true,
  "max_backoff_multiplier": 4,
  "enabled_at_ts": 1779200000,
  "enabled_at_tick": 42,
  "last_halt_reason": null
}
```
- An absent `yolo` block — or `enabled: false` — means yolo is off and the campaign is driven manually by `/cc-fuzzer:tick`. Yolo is a deliberate user opt-in via `/cc-fuzzer:yolo on`.
- `enabled` — when true, each WARM tick emits a `YOLO_NEXT:` next-tick directive (consumed by the main-thread `/cc-fuzzer:tick` skill; inside the YOLO self-paced `/loop` it sets the next iteration with `ScheduleWakeup`) AND the orchestrator follows the operator stance for the active `mode` (see `agents/fuzz-orchestrator.md`). `/cc-fuzzer:yolo on` starts the chain (runs the first tick immediately); it then self-advances unattended until a halt or `off`.
- `mode` — how each tick decides what to do (default `hybrid`):
  - `guided` — the legacy deterministic precedence table; `sleep` is the last resort. No per-tick reasoning beyond the table.
  - `hybrid` — the orchestrator (Sonnet) reasons over `yolo_state.evaluation` (cost posture, redundancy ledger, progress) to choose **wait / act / consult** and which action; the precedence table is a fallback prior. `wait` is first-class.
  - `self_loop` — the orchestrator reasons freely from the evaluation signals + `plan.md`; the precedence table is a menu, not a mandate. It may chain a multi-step strategy across ticks. The hard caps and the redundancy/cost ledger still bind.
- `aggressiveness` — `conservative` / `balanced` / `aggressive`; how readily a tick acts vs waits, decoupled from `mode`. Defaults from `mode` when absent (guided→conservative, hybrid→balanced, self_loop→aggressive). Under `aggressive`: a self-climbing fuzzer never forces `wait`; an empty/`sleep` gap-branch maps to `act` (pursue the strategic toolbox the gap engine can't see — harness/CVE/review/PoC/plan); the wait-backoff does not compound; and the `soft_cost_fraction` default rises to 0.8. Written by `scripts/yolo-state.sh enable` (from `--aggressiveness` or derived from `--mode`).
- `interval_seconds` — base delay between auto-scheduled ticks (default 1800 = 30 min). Hard floor: 60s. Under `hybrid`/`self_loop` a `wait` disposition applies adaptive backoff up to `max_backoff_multiplier × interval_seconds` — except under `aggressiveness: aggressive`, where the backoff does not compound (stays at `interval_seconds`) so priorities never go stale across a long idle stretch.
- `max_ticks` — hard tick cap (default 24 ≈ 12 hours at the 30-min interval). Counted from `enabled_at_tick`.
- `max_cost_usd` — soft cost cap (default 10.0). Estimated by `ledger.spend()` from the `events.jsonl:agent_call` rows (host-measured rows superseding the orchestrator's; `tick` rows never bill), each call priced at its reported model's rate, else its agent's (`cc_fuzzer_core/data/models.json` `pricing`, see the `models` block); not a billing source of truth. The hard halt fires at 100%.
- `stop_on_no_progress_ticks` — halt after N consecutive zero-delta tick-coverage roundups (default 30 ≈ 15 hours stuck). **Under `guided`/`balanced` this is a direct flat-count halt. Under `self_loop`/`aggressive` it is gated by the escalation ladder** (see `plateau_escalate_ticks` and `yolo_state.evaluation.ceiling_probe`): a plateau does not halt directly — it first triggers structural reshapes (rewrite entry / new harness / mock / engine swap) and a pre-halt consult, and the `no_progress` halt fires only when the ladder reaches stage 3 (avenues attempted AND a consult returned nothing). The honest `halt_reason` then names what was tried.
- `plateau_escalate_ticks` — (`self_loop`) number of flat-coverage ticks before the reshape→consult→halt escalation ladder begins (default 8). Auto-clamped to `< stop_on_no_progress_ticks` by `yolo-state.sh enable`. Smaller = react to plateaus sooner; the ladder then runs structural moves while still flat, so the campaign keeps breaking through ceilings instead of idling to the no-progress cap.
- `crash_storm_threshold` — halt when one interval yields ≥ N new findings (default 10).
- `redundancy_threshold` — (hybrid/self_loop) suppress an agent after this many consecutive unproductive dispatches (default 2). Surfaced in `yolo_state.evaluation.agent_ledger`.
- `soft_cost_fraction` — (hybrid/self_loop) fraction of `max_cost_usd` at which cost `posture` becomes `throttle`: prefer cheap/deterministic actions and defer Opus agents (default 0.6; default 0.8 when `aggressiveness: aggressive`, so strategic Opus levers stay available longer).
- `cost_cap_enabled` — when `false` (set by `/cc-fuzzer:yolo on --no-cap`), cost is removed as a constraint entirely: the soft `throttle` posture is never entered **and** the hard `max_cost_usd` halt is suppressed, so the campaign runs regardless of spend until a non-cost halt fires (tick cap / no-progress / crash-storm) or the operator stops it. Default `true`. Surfaced in `yolo_state.evaluation.cost.cost_cap_enabled`; the hard-halt gate lives in `cc_fuzzer_core/state/derive_tick.py`.
- `max_backoff_multiplier` — (hybrid/self_loop) cap on adaptive wait backoff (default 4).
- `enabled_at_ts` / `enabled_at_tick` — written by `scripts/yolo-state.sh enable`; used to scope halt-condition + evaluation computation.
- `last_halt_reason` — human-readable reason from the most recent auto-halt (or null when never halted / freshly enabled).

Toggled via `/cc-fuzzer:yolo on [--mode ...] [--aggressiveness ...]|off|status` which wraps `scripts/yolo-state.sh`. `/fuzz-stop` always sets `enabled=false` (escape hatch).

**Operator stance during yolo**: see the corresponding section in `agents/fuzz-orchestrator.md`. The short version: under `guided`/`conservative`, `sleep` is the last resort and a self-climbing fuzzer means wait. Under `hybrid`/`balanced`, the orchestrator acts on a concrete gap move even while the fuzzer climbs, and waits (with backoff) only when there's no gap move, every actionable agent is suppressed, or cost is throttling Opus. Under `self_loop`/`aggressive`, a self-climbing fuzzer is **not** a reason to idle — when no gap move remains it pursues the strategic toolbox (harness/CVE/review/PoC/plan) in parallel, and waits only when a hard constraint binds.

**`models` block** (optional) — per-campaign override of the model aliasing in `cc_fuzzer_core/data/models.json` (`cc-fuzzer models show` prints the effective mapping):
```json
"models": {
  "tiers":   { "deep": "opus" },
  "agents":  { "crash-triager": "standard", "seed-generator": "my-model-id" },
  "pricing": { "my-model-id": { "input_per_mtok": 0.5, "output_per_mtok": 2.0 } },
  "default_tier": "standard"
}
```
- `tiers` — tier → model id (`deep` → `opus`, `standard` → `sonnet`, `fast` → `haiku` by default).
- `agents` — agent → tier name, or a literal model id. Unknown agents run on `default_tier`.
- `pricing` — model id → USD per million input/output tokens, plus optional `cache_read_per_mtok` / `cache_write_per_mtok` (default 0.1× / 1.25× the input rate). Advisory: drives `yolo_state.estimated_cost_usd`, the `cost_cap` halt and `evaluation.cost` (whose `opus_usd` / `opus_calls` count the **deep** tier). An unpriced model is charged at the default tier's rate.
- Every key is a partial overlay on the packaged mapping; a JSON file named by `$CC_FUZZER_MODELS` (same shape) is layered on top of this block and wins.

**`features` block** (optional) — feature flags for the unscored subsystems (`cc_fuzzer_core/features.py`; `cc-fuzzer feature list [--json]` prints the effective values, `cc-fuzzer feature enabled <name>` answers with its exit code: 0 on, 1 off, 2 unknown name). The four core flags default to `true`; turning one off gates its subsystem (nothing is deleted). The three `cull_*` flags gate the optional cull integration and default to `false`:
```json
"features": {
  "impact_tiering": true,
  "disclosure_reporting": true,
  "logic_oracles": true,
  "advisory_lookup": true,
  "cull_intake": false,
  "cull_feedback": false,
  "cull_query_engine": false
}
```
- `impact_tiering` — exploit-tier / CVSS / weaponization work. Off: the `impact_review` lever and the `poc_upgrade` weak-PoC signal are never eligible, and `findings.sh promote` no longer requires `--boundary` / `--precondition` / `--projected` (recorded in `realism_attestation` only when given).
- `disclosure_reporting` — disclosure reports. Off: `cross-ref-findings.sh` and `blame-finding.sh` (report-only helpers) print nothing and exit 0, `campaign-header.sh` drops its `authorization:` block (and never reads `authorization.json`), and `campaign-init.sh` does not emit `authorization.json.example`.
- `logic_oracles` — oracle-driven (logic-bug) fuzzing. Off: only the `crash` oracle is accepted — `write-harness-built.sh --oracle-config` with another `type` and `findings.sh add` with a non-`crash` `ORACLE_TYPE` exit 2 — and `oracle-smoke-test.sh` is a no-op (exit 0).
- `advisory_lookup` — CVE / advisory intel. Off: `cve-context-build.sh` exits 0 with a skip notice and writes nothing, the `cve_refresh` lever is ineligible, `toolbox.references.cve_patterns_md` is omitted, and `cross-ref-findings.sh`, the ceiling probe and the code-review prescan ignore any `cve-context-*.json` on disk (all of them already tolerate a missing one).
- Precedence, lowest to highest: the default (`true`) < `cve.enabled` (alias for `advisory_lookup` only) < this block < `$CC_FUZZER_FEATURES`. The env var is a comma/space-separated list: `-name` turns a flag off, `+name` or a bare `name` turns it on, later entries win (e.g. `CC_FUZZER_FEATURES="-advisory_lookup,-disclosure_reporting"`).
- `cull_intake` / `cull_feedback` / `cull_query_engine` — the optional cull integration (`cc_fuzzer_core.integrations.cull`): reading cull's bug-candidate SARIF, writing `state/cull/feedback.jsonl`, and routing the codeql query engine through `cull query`. See "cull findings in code-review/v1" and `docs/EMBEDDING.md` §13.
- Values must be booleans and names must be one of the seven above; `validate-state.sh` reports anything else as an error (the flag reader ignores such entries and keeps the default).
- When any default-on flag is off, `campaign-header.sh` prints `Features disabled: <names>` (an optional integration that is merely not enabled is not listed) under the campaign meta, so plugin agents skip the matching `<!-- feature:<name> -->…<!-- /feature -->` sections of their prompts (the prompt renderer, `cc-fuzzer prompts`, strips them from rendered prompts).

**Core blocks** (optional; each documented where it is used, in `docs/EMBEDDING.md`). `validate-state.sh` accepts exactly these top-level keys besides the ones above, and a key it does not know fails validation, so `tick state` reports `corrupted`:

| key | read by | EMBEDDING.md |
|---|---|---|
| `poc` | `findings promote` (verifier complexity soft caps) | — |
| `variants`, `build` | `variants` / builders: per-variant overrides, `verify_variant_source` | §7, §2 |
| `verification` | the final verifier: `final_step`, `timeout_s`, `authoritative` | §2, §8 |
| `query` | the query lever: budget, engines, `codeql_db`, `codeql_direct`, `codeql_engine` | §5.1 |
| `patch` | patch validation: commands, `steps` policy, `extra_gates` | §4 |
| `submission` | the submission policy | §2 |
| `determinism` | replay / minimize / sensitivity budgets, fuzzer seed | §11.1 |
| `gate` | the write gate: `protected_dirs`, `allow_commands` | §10 |
| `cull` | the optional cull integration | §13 |

**Lifecycle**: REWRITABLE. Single canonical version. Replaced atomically.

### `state/fuzzers.json` — REWRITABLE (live manifest)

Schema: **`fuzzers/v2`**. Records the *live* state of each running slot — what `fuzz-config.json` declared is what *should* run; this file records what *is* running. Each slot carries the `harness` it fuzzes.

```json
{
  "schema": "fuzzers/v2",
  "slots": [
    {
      "slot": "parser-main",
      "harness": "parser",
      "engine": "libfuzzer",
      "binary": "fuzz/harnesses/parser/harness/parser_fuzzer",
      "pid": "13014",
      "pgid": "13014",
      "started_at": "2026-05-14T08:00:00Z",
      "log_file": "fuzz/state/fuzzer-parser-main.log",
      "pid_file": "fuzz/state/fuzzer-parser-main.pid",
      "engine_file": "fuzz/state/fuzzer-parser-main.engine",
      "role": null,
      "afl_power_schedule": null,
      "restart_count": 0,
      "last_restart_at": null
    }
  ]
}
```

**Required per slot**: `slot`, `harness`, `engine`, `binary`, `pid`, `pgid`, `started_at`, `log_file`, `pid_file`, `engine_file`, `restart_count`.
**Optional per slot**: `role`, `afl_power_schedule`, `last_restart_at`.

**Writer**: `launch-fuzzer-slot.sh` writes/updates entries on each (re)launch. `check-slot-liveness.sh` updates `restart_count` and `last_restart_at` on each detected death-and-relaunch.

**Lifecycle**: REWRITABLE. Slot entries are removed only when the user runs `stop-fuzzer.sh --slot <name>` (or `/fuzz-reset` for the whole manifest). A slot whose PID is dead but whose entry remains is just "expected slot, currently down" — the next `check-slot-liveness.sh` tick will relaunch it.

### `state/findings.jsonl` — `finding/v2` — APPEND-ONLY (with one in-place edit case)

One finding per line. JSONL format. Strictly append-only for **new** findings; in-place editing is permitted **only** to update the dedup count, last-seen timestamp, and `harnesses[]` membership on existing findings. This is the single candidate ledger for the whole campaign, regardless of whether a candidate came from a crash or a code-review import.

```json
{"schema":"finding/v2","id":"f001","stack_hash":"a1b2c3d4e5f6g7h8","harnesses":["parser"],"category":"heap-buffer-overflow","subcategory":"READ-1B","location":"get_wchar@charset.c:661","exploitability":"medium","root_cause":"multi-byte UTF-8 lead byte at last allocated byte triggers OOB read of continuation bytes","reproducer":"fuzz/crashes/known/f001/repro.bin","first_seen":"2026-05-03T13:42:00Z","last_seen":"2026-05-03T18:14:22Z","dedup_count":4,"status":"finding","sanitizer_report_excerpt":"==13355==ERROR: AddressSanitizer: heap-buffer-overflow on address ..."}
```

**Required fields**: schema, id, stack_hash, harnesses, category, location, exploitability, root_cause, reproducer, first_seen, last_seen, dedup_count. (`harnesses` is a non-empty array; every entry is an existing harness name. A `source: "code_review"` candidate omits `stack_hash` and `reproducer` until a PoC run produces them — see below.)
**Optional fields**: subcategory, sanitizer_report_excerpt.

**`status` enum** (the findings.jsonl ledger lifecycle — distinct from the code-review snapshot's own `status` lifecycle, documented under `code-review/v1`): `candidate | finding | stale` (mirror of `enums.py` `FINDING_STATUS`).
- `candidate` — recorded but not yet promoted through the realism gate. The default for a fresh crash or a freshly imported code-review candidate.
- `finding` — promoted: its verification step confirmed it. **A `finding`-status record MUST carry its promotion receipt**: a `realism_attestation` object under the default `poc-realism` final step (see below), or a `verification` block `{step, status: "confirmed"}` naming any other `verification.final_step`.
- `stale` — invalidated by a rebuild; the reproducer no longer reproduces. Its `reproducer` lives under `fuzz/crashes/stale/<id>/repro.bin`.

**`realism_attestation`** (object; **required when `status == "finding"` and the confirming step is the default `poc-realism`**, absent otherwise) — the promotion receipt written by `findings.sh promote` when a candidate clears the realism gate. It records *how* the bug was shown to cross a real trust/privilege boundary, so a promoted finding always carries its own proof-of-realism:

```json
"realism_attestation": {
  "driver": "poc.c (public-API program, no harness)",
  "verifier": "fuzz/findings/f001/repro/verify.sh",
  "boundary": "confidentiality: attacker reads adjacent heap past the buffer",
  "precondition": "input reaches get_wchar via the public iconv() entry",
  "projected_vs_demonstrated": "demonstrated (verify.sh exits 0 on the crossing)",
  "verifier_lines": 38,
  "verifier_tools": ["clang", "asan"],
  "promoted_at": "2026-05-04T19:00:00Z"
}
```

Fields: `driver`, `verifier`, `boundary`, `precondition`, `projected_vs_demonstrated`, `verifier_lines`, `verifier_tools`, `promoted_at`.

**Additive optional fields**:

- `verified_against_build` — the `build_command_hash` the finding was last reproduced against; lets a rebuild detect that the reproducer needs re-verification.
- `stale_against_build` — set when a rebuild invalidated the reproducer: the `build_command_hash` it failed against (paired with `status: "stale"`).
- `source` — `"crash"` (default; a fuzzer-discovered crash or oracle violation routed by `crash-triager`) or `"code_review"` (a logic-bug candidate imported from a `code-review/v1` snapshot via `findings.sh import-cr`). When absent, treat as `"crash"`. (Mirror of `enums.py` `FINDING_SOURCE`.)
- `cr_ref` — present ONLY when `source == "code_review"`: the `cr_hash` of the originating code-review finding. The dedup key for `import-cr` and the back-link to the code-review snapshot's evidence.
- `code_review_evidence` — for a `code_review`-sourced candidate, the evidence string carried over from the cr finding so a reader doesn't have to chase the snapshot.
- `oracle_type` — `crash | invariant | roundtrip | differential | metamorphic` (mirror of `enums.py` `ORACLE_TYPE`). Omitted on crash findings; present on logic findings. Identifies *how the bug was detected*, not its bug class (that's `category`).

**Verification and report fields** (written by the triager):

- `poc_kind`: `c_program | python_ctypes | cli_invocation | ipc_replay | poc_unverified` — the form of the target-realistic reproducer.
- `poc_path`: relative path to the `fuzz/findings/<id>/repro/` directory.
- `cvss_v3_1`: object — `{ vector_string, base_score, severity_label, source: "triager_estimate" }`. The `source` field is mandatory and exists so the maintainer-facing report can disclaim our score as a starting estimate, not authoritative.
- `cwe_id`: e.g., `"CWE-787"`.
- `principles_audit`: object capturing the artifact-filter outcome — `{ harness_correctness, api_contract, public_api_reachability, entry_point_currency }`, each `{ verdict: "pass"|"fail"|"n/a", note: string }`.
- `verification`: object — `{ deterministic_replay: "pass"|"fail"|"n/a", target_realistic_reproducer: "pass"|"fail"|"n/a", route: "A"|"B"|null, weakly_verified: bool }`. A finding confirmed by a non-default `verification.final_step` also carries `step` (the verifier's name) and `status` (`"confirmed"` on a promoted finding) here. `weakly_verified: true` is set when neither Route A (target CLI) nor Route B (minimal public-API program) was buildable; the finding still files but the report surfaces the limitation honestly.
  - **Exploit sub-fields** (written by `poc-builder` into the same `verification` object; absent until a PoC is built): `exploit_built: bool`; `exploit_tier: "A"|"B"|"C"`; `exploit_tier_reason: string` (free-form for A/B — e.g. `control_flow_hijack`; for C one of `bug_class_caps_impact | principles_audit_constrains | no_boundary_crossed | cost_exhausted`; or `realism_dispute` when the finding doesn't hold against the real target); `reproducibility_tier: 1|2|3` (1 in-the-wild binary, 2 downstream consumer, 3 public-API driver); `chained_findings: [<id>...]` (demonstrated-chain upstream finding ids); `chain_dependencies_valid: bool`; `attempts: int`; `verify_script_path: string`.
  - **`boundary_crossed`** (poc-builder; the trust boundary the `verify.sh` *demonstrated* the bug crossing): `{ type: "confidentiality"|"privilege"|"integrity"|"authentication"|"isolation"|"none", from: string, to: string, evidence: string }`. This is the false-positive gate — **Tier A/B require a `type` other than `none`**; `type: "none"` means the primitive crossed no boundary the attacker couldn't otherwise cross (e.g. a read of self-planted adjacent memory) and the finding must be Tier C. Projected (un-demonstrated) escalations are documented in `EXPLOIT.md`, never recorded here. See `references/threat-model.md` and `poc-builder` "Trust boundaries".
- `disclosure_state`: `pre_contact | maintainer_engaged | cve_requested | cve_assigned | published`. Drives the `/cc-fuzzer:report --mode` rendering.
- `weaponization`: optional object, present only when the triager attempted weaponization after the verification pipeline passed — `{ attempted: bool, achieved: bool, level: "trigger"|"control"|"exploit", notes: string }`. Failure here does NOT invalidate the trigger-level finding.

**Oracle-driven (logic) finding fields** (additive-optional; absent ⇒ `oracle_type == "crash"`, the memory-safety/sanitizer finding — see "Oracle-Driven Fuzzing"; `oracle_type` itself is listed above):

- `divergence`: object, present only when `oracle_type != "crash"`. Records the evidence a logic finding stands on, in place of a sanitizer stack trace: `{ property_id: string, comparison: string, observed: string, expected: string, reference?: string, input_form?: string }`. `property_id` names the violated invariant / round-trip pair / reference comparison; `observed`/`expected` are the divergent values (truncated/normalized); `reference` names the second implementation for `differential`.

**For logic findings, `stack_hash` is the property-divergence hash** — `sha256(oracle_type | property_id | divergence_class)[:16]` — not a stack trace hash. This keeps the `findings.sh dedup` / `find-by-hash` machinery unchanged: two violations of the same property on the same oracle dedup together regardless of input.

**Allowed values** (mirror of `enums.py` — `CATEGORIES`, `EXPLOITABILITY`):
- `category`: crash classes — `heap-buffer-overflow | heap-use-after-free | stack-buffer-overflow | global-buffer-overflow | stack-overflow | null-deref | wild-read | wild-write | wild-access | format-string | assertion-failure | ubsan-<kind> | oom | timeout | flaky | harness-artifact`; logic classes (oracle-driven) — `invariant-violation | roundtrip-mismatch | differential-divergence | parser-differential | auth-bypass | access-control | incorrect-validation | canonicalization | state-confusion | integer-truncation | logic-error`. (`ubsan-<kind>` is validated by prefix, not membership.)
- `exploitability`: `likely | medium | unlikely | harness-artifact`

**ID assignment rule**: monotonically increasing zero-padded `f001`, `f002`, etc. The next ID is the highest existing id + 1.

**In-place edit rule** (the only permitted mutations):
When a duplicate crash from harness X is observed, the triager **must** update the matching finding's line atomically:
1. Read all lines, find the line where `stack_hash` matches.
2. Increment `dedup_count` by 1.
3. Update `last_seen` to the current ISO 8601 timestamp.
4. If `X` is not already in `harnesses[]`, append it (and rewrite `fuzz/crashes/known/<id>/harnesses.txt` to match).
5. Rewrite the entire file atomically (write to `.tmp`, `mv`).

Beyond this dedup case, the only other permitted mutations are: promotion (`findings.sh promote` flips `status` → `finding` and adds `realism_attestation`); re-verification after a rebuild (`findings.sh verify` sets `verified_against_build`); rebuild invalidation (`findings.sh stale-mark`: `status` → `stale`, set `stale_against_build`); the triager's harness-artifact reclassification (`category`/`exploitability` → `harness-artifact`, see `harness-corrections.jsonl`); and `findings.sh remove`, which deletes the line after staging it, `fuzz/findings/<id>/` and `crashes/known/<id>/` to `fuzz/.trash/<ts>/`. No other fields may be modified after the finding is first recorded.

**Implementation helper**: `scripts/findings.sh add|dedup|add-harness|verify|stale-mark|list-candidates|promote|remove|drop|import-cr|count|list|find-by-hash` (`findings.sh help`) — abstracts the read-modify-write so subagents don't have to.

### `state/events.jsonl` — APPEND-ONLY (strict)

```json
{"schema":"event/v1","ts":1714789234,"tick":14,"event":"tick","branch":"concolic","reason":"plateau, 2 concolic-eligible gaps","duration_ms":3540,"agent_called":"concolic-executor"}
{"schema":"event/v1","ts":1714789290,"tick":14,"event":"agent_call","agent_called":"concolic-executor","tokens_in":2104,"tokens_out":487,"source":"orchestrator"}
{"schema":"event/v1","ts":1714789291,"tick":14,"event":"agent_call","agent_called":"concolic-executor","tokens_in":1830,"tokens_out":512,"cache_read":40210,"cache_write":6100,"model":"claude-haiku-4-5-20251001","source":"host-hook","call_id":"a1b2c3d4e5f6"}
```

**Required**: schema, ts, tick, event.
**Conditionally required by `event` value**:
- `event="tick"`: branch, reason, duration_ms. Optional `agent_called` (the dispatch this tick made). A tick row is **not billable**: any `tokens_in`/`tokens_out` on it (older campaigns wrote them) are ignored by spend.
- `event="agent_call"`: agent_called, tokens_in, tokens_out. These rows are the **spend ledger** (`cc_fuzzer_core.ledger`, `cc-fuzzer ledger append|spend|show`):
  - `source` — who recorded the call (`enums.py` `LEDGER_SOURCE`): `orchestrator` (the model's own `events.sh agent_call`; advisory), `host-hook` (the plugin's `SubagentStop` hook, `hooks/ledger-append.sh`, measured from the subagent transcript) or `driver` (the core loop driver, `cc_fuzzer_core.loop`, from its `AgentResult`). **Absent = `orchestrator`** (rows written before the field existed; event/v1 is unchanged).
  - `call_id` — the host's id for the call (the Claude Code `agent_id` for `host-hook`). Required for `host-hook` / `driver`, absent on orchestrator rows. **Per `call_id` the report with the largest total tokens counts** (`tokens_in + tokens_out + cache_read + cache_write`; the earliest on a tie): a transcript sum only grows (a blocked subagent continues, the asynchronous transcript flush catches up), so a larger later report appends a replacing row that keeps the call's original `tick`, and an equal or smaller report writes nothing. Still strictly append-only — the replaced rows stay, spend ignores them.
  - optional `cache_read`, `cache_write` (prompt-cache tokens; written when non-zero), `model` (the model id the host reported; priced by family, e.g. `claude-opus-4-1` → `opus`) and `transcript` (absolute path of the transcript the usage was summed from; `cc-fuzzer ledger reconcile` re-reads it at tick start and appends a replacing row if the total grew).
  - **Precedence**: when a `host-hook` or `driver` row exists for an agent and `tick`, the `orchestrator` rows for that same agent and tick are superseded — spend ignores them. A row with no tokens at all is a dispatch marker, not a billable call.
  - `ledger.spend()` is the only spend reader: `yolo_state.estimated_cost_usd`, the `cost_cap` halt and `evaluation.cost` all come from it.
- `event="error"`: error_message.
- `event="campaign_start"`, `event="campaign_resume"`, `event="campaign_stop"`: no extra fields required.

**Strict append-only**: never edit existing lines. Add new lines only.

### `state/harness-corrections.jsonl` — APPEND-ONLY (triager → harness-writer feedback)

One record per line, schema `harness-correction/v1`. Written by `crash-triager` when a high-dup-count finding (default threshold: `dedup_count >= 5`) fails a re-audit of the four-principle artifact filter. The triager is signalling: "the existing finding was filed in good faith, but the pattern of repeats clarifies that this is actually a harness artifact — the harness needs a correction." `harness-writer` reads this log on its next invocation to refine the harness.

```json
{
  "schema": "harness-correction/v1",
  "ts": 1779200000,
  "finding_id": "f005",
  "stack_hash": "abcdef0123456789",
  "principle": "harness_correctness" | "api_contract" | "public_api_reachability" | "entry_point_currency",
  "suggested_fix": "harness:42 memcpy(dst, data, len-1) — drop the off-by-one OR validate len ≥ 1 first",
  "evidence": "<optional: file:line citation>"
}
```

**Required fields**: schema, ts, finding_id, stack_hash, principle, suggested_fix.
**Optional fields**: evidence.

**Strict append-only**. The triager also updates the corresponding finding's `category` and `exploitability` to `harness-artifact` via the dedup-write exception in `findings.jsonl`, so the reclassification is visible in both files.

### `state/dropped_crashes.jsonl` — APPEND-ONLY (transparency log)

One record per line, schema `dropped-crash/v1`. Records every crash candidate the triager filtered out before it became a finding — with the reason, the verification stage that rejected it, and (when applicable) the principle that was violated. Lets a maintainer who asks "why didn't you report X?" get a deterministic answer with a citation, instead of "we just didn't think it counted."

```json
{
  "schema": "dropped-crash/v1",
  "ts": "2026-05-18T14:00:00Z",
  "crash_file": "fuzz/crashes/new/parser__abcdef1234567890.bin",
  "stack_hash_partial": "abcdef12",
  "stage": "artifact_filter" | "deterministic_replay" | "target_realistic_reproducer",
  "principle": "harness_correctness" | "api_contract" | "public_api_reachability" | "entry_point_currency" | null,
  "reason": "fuzz bytes do not reach the crash site; harness threads them through a length-mismatched memcpy that itself is the trigger",
  "evidence": "see harness lines 42-58: memcpy(dst, data, len-1) with len from raw input — UB independent of target"
}
```

**Required fields**: schema, ts, crash_file, stage, reason.
**Optional fields**: stack_hash_partial, principle, evidence.

**`stage` values**:
- `artifact_filter` — failed one of the four principles (artifact-filter step).
- `deterministic_replay` — crash was flaky; top stack frames not identical across ≥3 replays.
- `target_realistic_reproducer` — verification step 3 couldn't produce a reproducer outside the harness.

`principle` is required only when `stage == artifact_filter`. For the other stages it's `null`.

**Strict append-only**. Maintainer-visible artifact when included with a finding bundle.

### `fuzz/findings/<id>/repro/` — REWRITABLE per-finding reproducer bundle

Self-contained directory created by `scripts/build-poc-repro.sh` for every finding that passes the verification pipeline:

```
fuzz/findings/<finding_id>/repro/
├── README.md          # auto-generated — finding id, CVSS estimate, CWE, brief description
├── build.sh           # compiles the reproducer in the cc-fuzzer Nix dev shell
├── run.sh             # executes; expects an ASan crash with the recorded top frames
├── poc.c              # Route B: ~30-line program using public headers only
│   poc.cc / poc.py    # (or Python ctypes/cffi if more appropriate)
│   poc.sh             # (or shell wrapper invoking the target's CLI for Route A)
├── input.bin          # the minimised crashing input
└── asan.log           # ASan output captured from a successful run, for cross-check
```

Goal: a maintainer can `tar czf` this directory and verify the crash with no other artifacts from the campaign repo. The reproducer **must not** reference the fuzz harness binary; that's the entire point of the verification pipeline.

The finding's `poc_path` field points at this directory. `poc_kind` records which file is the entry point (`c_program` → `poc.c`/`poc.cc`, `python_ctypes` → `poc.py`, `cli_invocation` → `poc.sh`, `ipc_replay` → `poc.py` or `poc.sh`).

### `state/snapshots/coverage-<harness>-<ts>.json` — IMMUTABLE

Already produced by `snapshot-coverage.sh`. Schema is **`coverage-snapshot/v2`**; the `instrumentation` field is documented under "Strict Instrumentation" below.

```json
{
  "schema": "coverage-snapshot/v2",
  "harness": "parser",
  "timestamp": 1714789200,
  "engine": "libfuzzer",
  "fuzzer_stats": {"execs": 158653, "paths": 890, "crashes": 7, "hangs": 0, "execs_per_sec": 603},
  "coverage": {"lines_covered": 845, "lines_total": 4613, "line_pct": 18.3},
  "instrumentation": {
    "tracking_enabled": true,
    "coverage_build_present": true,
    "llvm_cov_available": true,
    "coverage_run_ok": true,
    "parsed_engine_log": true,
    "fork_mode": false,
    "ok": true,
    "errors": []
  },
  "previous_snapshot_ts": 1714789140,
  "new_crashes_since_previous": ["fuzz/crashes/new/parser__abc123.bin"],
  "top_unreached_functions": ["parse_extended_chunk", "store_ansi_err"]
}
```

**Required**: schema, harness, timestamp, engine, fuzzer_stats, coverage, instrumentation. (`harness` must match the filename prefix.)
**Optional**: previous_snapshot_ts, new_crashes_since_previous, top_unreached_functions.

Filename ts must equal the `timestamp` field. Once written, the file is never modified.

#### Strict Instrumentation

The `instrumentation` block records whether the snapshot's numbers can be trusted:

| Field | Meaning |
|---|---|
| `tracking_enabled` | `coverage_tracking` from harness-built.json — was the user opted in? |
| `coverage_build_present` | Does `coverage_binary` exist and is it executable? |
| `llvm_cov_available` | Did `snapshot-coverage.sh` find both `llvm-cov` and `llvm-profdata`? |
| `coverage_run_ok` | Did the coverage binary actually run and produce parseable profdata? |
| `parsed_engine_log` | Did fuzzer-engine log parsing produce non-zero exec stats? |
| `fork_mode` | Is libFuzzer running with `-fork=N`? Affects log parsing path. |
| `ok` | Roll-up: true iff all the above are consistent given `tracking_enabled`. |
| `errors` | Human-readable list of what went wrong, if anything. |

If `tracking_enabled` is true but `ok` is false, the snapshot's coverage numbers should not be trusted. The orchestrator's `update-current.sh` reads this and sets `recommendation.branch = "fix_instrumentation"` instead of acting on bogus zeros.

### `state/snapshots/gaps-<harness>-<ts>.json` — IMMUTABLE

Produced by `coverage-analyst`. Shape:

```json
{
  "schema": "gaps-report/v1",
  "harness": "parser",
  "timestamp": 1714789100,
  "snapshot_file": "fuzz/state/snapshots/coverage-parser-1714789100.json",
  "gaps": [
    {
      "id": "g001",
      "file": "src/parser.c",
      "function": "parse_extended_chunk",
      "line_range": [482, 510],
      "reason": "format_barrier",
      "hint": "Add the 4-byte magic 'eXIf' to dict.txt",
      "recommended_agent": "seed-generator"
    }
  ]
}
```

**Required gap fields**: id, file, function, line_range, reason, hint, recommended_agent.
**Optional gap fields**: `harness_action`, `proposed_entry`, `mock_target` (additive; see below).
**Allowed `reason` values** (mirror of `enums.py` `GAP_REASONS`): `harness_gap | format_barrier | state_precondition | value_constraint | direct_compare | checksum_barrier | deep_path_condition | delta_target | cve_hotspot | code_review_target | dead`.
**Allowed `recommended_agent` values**: `harness-writer | seed-generator | mutator | concolic-executor | none`.

**`harness_action`** (optional, on `harness_gap` / `state_precondition` gaps) names *which* harness reshape reaches the gap, so the orchestrator's plateau-breaking levers dispatch the right structural move instead of a blind "extend": `extend` (grow the current body-walk) | `entry_swap` (rebuild against a different entry — set `proposed_entry`) | `new_harness` (a brand-new harness — set `proposed_entry`) | `mock` / `driver` (mock an external dependency — set `mock_target`) | `engine_swap` (the gap mix favours AFL++/Redqueen over libFuzzer). These flow into the ceiling-probe's `structural_candidates`. **Discipline**: a function unreachable by the *current* harness but reachable via a reshape is `harness_gap` + `harness_action`, **never** `dead` — `dead` means unreachable by ANY harness design (a true cleanup stub). Mis-tagging reshape-reachable surface as `dead` is what makes a `self_loop` campaign park prematurely.

The `delta_target` reason marks gaps whose enclosing function appears in the latest `state/snapshots/delta-*.json` (recently-changed code per the user's chosen git range). It's a priority signal layered on top of the underlying root cause. Only assigned when a `delta-*.json` exists; absence of a delta artifact means delta weighting is disabled.

The `direct_compare` reason marks branches whose comparison operands cmplog has already observed at runtime; the operand will be present in the most recent `fuzz/state/cmplog-dict-<harness>-<ts>.dict`. These gaps are reported for visibility but the orchestrator does NOT dispatch a specialist for them — `recommended_agent` must be `none`. `update-current.sh` excludes them from `for_concolic` / `for_seedgen` / `for_harness` / `for_mutator` and counts them under `gaps.direct_compare` instead.

**Cap**: max 15 gaps per report (coverage-analyst convention; not validated).

Filename ts equals `timestamp` field. Immutable once written.

### `state/snapshots/tick-coverage-<ts>.json` — IMMUTABLE

Produced by `scripts/tick-coverage-roundup.sh` (auto-invoked from `update-current.sh`). Aggregates the newest per-harness `coverage-*.json` snapshot into a single tick-level view. Shape:

```json
{
  "schema": "tick-coverage/v1",
  "timestamp": 1779100000,
  "mode": "multi",
  "harnesses": [
    {
      "name": "polkit",
      "lines_covered": 482,
      "lines_total": 3010,
      "pct": 16.01,
      "delta_since_last_tick": 7,
      "first_seen": false,
      "instrumentation_ok": true,
      "snapshot_file": "fuzz/state/snapshots/coverage-polkit-1779099800.json",
      "snapshot_ts": 1779099800,
      "snapshot_age_seconds": 200,
      "stale": false
    }
  ],
  "overall": {
    "lines_covered": 980,
    "lines_total": 6020,
    "weighted_pct": 16.28
  },
  "stale_harnesses": [],
  "stale_threshold_seconds": 600
}
```

**Required fields**: schema, timestamp, mode, harnesses, overall.

**Per-harness fields**: name, lines_covered, lines_total, pct, delta_since_last_tick, first_seen, instrumentation_ok, snapshot_file, snapshot_ts, snapshot_age_seconds, stale.

**`stale`** is true when `snapshot_age_seconds > stale_threshold_seconds` (default 600). A stale harness usually means instrumentation broke between snapshots — silent zeros that the orchestrator would otherwise miss. The roundup surfaces this in `stale_harnesses[]` so the orchestrator can flag it in the tick output.

**`delta_since_last_tick`** compares against the previous `tick-coverage-*.json` (same harness name match). For a harness's first appearance, `first_seen=true` and `delta=0`.

**`overall.weighted_pct`** = `sum(lines_covered) / sum(lines_total) * 100`. Useful for "is the campaign making progress overall?" without summing per-harness percentages (which would be wrong).

Embedded inline as `current.json.tick_coverage` so consumers reading `current.json` get the aggregate without a second file read. Validator runs in lenient mode (same rationale as the other snapshot files: forward-compat for evolving fields).

### `state/snapshots/tick-briefing-<ts>.json` — IMMUTABLE (consult input)

Produced by `scripts/tick-briefing.sh`. The orchestrator writes this on consult ticks (every Nth tick or on coverage stall) and hands the path to `planner-consult`. The briefing is intentionally small (~1 KB) so the Opus call stays cheap.

```json
{
  "schema": "tick-briefing/v1",
  "ts": 1779100000,
  "tick_number": 42,
  "trigger": "scheduled" | "coverage_stall" | "manual",
  "last_consult_ts": 1779099000,
  "last_consult_tick": 37,
  "ticks_since_last_consult": 5,
  "coverage": {
    "current_overall_pct": 16.28,
    "history": [
      {"ts": 1779098000, "weighted_pct": 14.10, "stale_harnesses": []},
      {"ts": 1779098500, "weighted_pct": 15.20, "stale_harnesses": []},
      {"ts": 1779099000, "weighted_pct": 15.90, "stale_harnesses": []},
      {"ts": 1779099500, "weighted_pct": 16.10, "stale_harnesses": []},
      {"ts": 1779100000, "weighted_pct": 16.28, "stale_harnesses": []}
    ],
    "delta_across_window": 2.18,
    "stale_harnesses": []
  },
  "active_gaps": {
    "total_pending": 12,
    "mix_by_reason": {
      "checksum_barrier": 3,
      "format_barrier": 2,
      "deep_path_condition": 4,
      "value_constraint": 3
    },
    "examples": [
      {"id": "g012", "reason": "checksum_barrier",
       "file": "src/parser.c", "function": "validate_crc",
       "recommended_agent": "concolic-executor",
       "hint": "16-bit CRC check at offset 0x4..."}
    ]
  },
  "dispatched_since_last_consult": [
    {"agent": "seed-generator", "tick": 39, "tokens_in": 8200, "tokens_out": 1100},
    {"agent": "coverage-analyst", "tick": 41, "tokens_in": 15400, "tokens_out": 2200}
  ],
  "findings_since_last_consult": {"count": 0, "ids": []},
  "sonnet_recommendation": {
    "branch": "generate_seeds",
    "reason": "plateau, 3 seedgen-eligible gaps pending"
  },
  "toolbox": {
    "top_lever": "poc_build",
    "ranked_levers": ["poc_build", "harness_extend"],
    "neglected_levers": ["harness_extend"],
    "tunnel_vision": false,
    "suggested_lever": null,
    "eligible_levers": [
      {"lever": "poc_build", "evidence": "1 confirmed finding(s) without an exploit bundle", "idle_ticks": 9, "cost_tier": "deep", "suppressed": false},
      {"lever": "harness_extend", "evidence": "for_harness=2", "idle_ticks": 6, "cost_tier": "standard", "suppressed": false}
    ]
  }
}
```

**Required fields**: schema, ts, tick_number, trigger, coverage, active_gaps, sonnet_recommendation.

**`toolbox`** mirrors `current.json.yolo_state.evaluation.toolbox` (compacted: per-lever `agent` dropped) so the consult can reason about *strategic* lever choice — `top_lever`, `ranked_levers`, `neglected_levers`, `tunnel_vision`, and the `eligible_levers[]` board — not just the gap mix. Empty `{}` when YOLO is inactive or the evaluation block is absent.

**`trigger`** values:
- `scheduled` — periodic consult per `fuzz-config.json:tick.consult_every_n` (default 5).
- `coverage_stall` — `tick_coverage.overall.weighted_pct` has not increased across the last 5 roundups; forces an early consult when configured.
- `manual` — set when `tick-briefing.sh` is run with `TRIGGER=manual`.

**`examples`** is capped at 8 entries by the briefing script — one example per gap reason to give the planner concrete texture without ballooning token cost. `dispatched_since_last_consult` is capped at 15.

Validator runs in lenient mode — schema may grow.

### `state/snapshots/planner-consult-<ts>.json` — IMMUTABLE (consult output)

Produced by the `planner-consult` agent. The orchestrator reads it, applies the verdict, and includes a one-line summary in the tick output.

```json
{
  "schema": "planner-consult/v1",
  "ts": 1779100050,
  "tick_number": 42,
  "briefing_file": "fuzz/state/snapshots/tick-briefing-1779100000.json",
  "verdict": "stay_course" | "redirect",
  "reason": "one-line summary surfaced in the tick output",
  "tactic": null | "force_concolic_on:g012" | "force_seedgen:g015" | "force_mutator" | "force_lever:poc_build" | "widen_scope" | "revise_plan" | "escalate_to_user",
  "rationale": "5-10 line explanation the planner wrote for the audit trail"
}
```

**Required fields**: schema, ts, verdict, reason.
**`tactic`** is required when `verdict == "redirect"`; null/absent when `verdict == "stay_course"`.

**Allowed tactics** (orchestrator applies inline; `revise_plan` triggers a full planner-revise pass; `escalate_to_user` halts the tick and asks the user for direction):

| Tactic | Orchestrator action |
|---|---|
| `force_concolic_on:<gap_id>` | Dispatch concolic-executor with the named gap, regardless of `recommendation.branch`. |
| `force_seedgen:<gap_id>` | Dispatch seed-generator with the named gap. |
| `force_mutator` | Dispatch mutator agent. |
| `force_lever:<lever>` | Dispatch the named strategic toolbox lever via the Action menu (e.g. `force_lever:harness_extend` → harness-writer, `force_lever:poc_build` → poc-builder, `force_lever:code_review` → `/fuzz-review`, `force_lever:cve_refresh` → `/cc-fuzzer:campaign --refresh-cve`). `<lever>` matches an `eligible_levers[]` entry in the briefing's `toolbox`. Orchestrator honors `posture` (defer an opus lever under `throttle`) and skips a suppressed agent. |
| `widen_scope` | Print the planner's scope-widening note for the user; do NOT modify the plan automatically. |
| `revise_plan` | Dispatch campaign-planner in revise mode in this same tick (heavier). |
| `escalate_to_user` | Surface the rationale and stop. User decides what to do next. |

Validator runs in lenient mode.

### `state/code-review.md` — REWRITABLE (code-review narrative)

Rendered by the merge step (`cc-fuzzer prescan merge`) after the Tier-2 review windows. The human/LLM-readable companion to `state/snapshots/code-review-<ts>.json`. Contains:

- Scope summary (files scanned, functions reviewed, LOC).
- Top focus areas (3–7), each with rationale + fuzzing recommendation + the findings clustered into that area.
- Top findings (medium + high confidence only) sorted by confidence then file. Each finding shows: file:line, function, pattern, evidence, exploitability hint, fuzzing recommendation, CVE pattern overlap, hotspot match.
- How-to-use-this guidance for each consuming agent.

**Purpose framing**: this is a starting map for the fuzzer, NOT a security audit and NOT a checklist of bugs to verify. The findings are PATTERNS the campaign should investigate by directing the fuzzer at the flagged regions.

**Lifecycle**: REWRITABLE, overwritten on every review run. The structured JSON snapshot is the immutable record.

### `state/snapshots/ceiling-probe-<ts>.json` — IMMUTABLE (self_loop plateau verdict)

Produced by `scripts/ceiling-probe.sh` (→ `cc-fuzzer state ceiling-probe`, `cc_fuzzer_core/state/ceiling.py`). Deterministic, no LLM. The "is this a real coverage ceiling?" verdict that decides whether a `self_loop` plateau may halt or must first escalate to structural reshapes. The same computation is folded into `current.json.yolo_state.evaluation.ceiling_probe` every tick by `update-current.sh` (via `yolo_evaluate`); this snapshot is the on-disk audit copy and the input the pre-halt `planner-consult` briefing reads.

```json
{
  "schema": "ceiling-probe/v1",
  "timestamp": 1779200000,
  "harness": "transport-auth",
  "plateau_active": true,
  "ladder_stage": 1,
  "is_real_ceiling": false,
  "ticks_since_gain": 10,
  "plateau_escalate_ticks": 8,
  "structural_candidates": [
    {"function": "auth_verify_server", "file": "src/transport-auth.c",
     "why": "gap_harness_action", "suggested_action": "entry_swap",
     "proposed_entry": "auth_verify_server", "mock_target": null,
     "engine_recommendation": null, "source_ref": "g004"}
  ],
  "untried_candidates": [ "…subset of structural_candidates…" ],
  "recommended_structural": {"suggested_action": "entry_swap", "proposed_entry": "auth_verify_server", "why": "gap_harness_action"},
  "attempted_since_plateau": [],
  "harness_writer_dispatches_since_plateau": 0,
  "consult_since_plateau": false,
  "engine_fit": {"current_engine": "libfuzzer", "cmplog_active": false, "redqueen_favoured_gaps": 4,
                 "gap_mix_favors": "redqueen", "recommendation": "add_aflpp_cmplog_slot",
                 "rationale": "4 checksum/format-barrier gap(s); engine libfuzzer, cmplog off"},
  "dead_count": 5,
  "summary": "plateau 10 ticks: 1 untried structural move(s); next = entry_swap → auth_verify_server"
}
```

**Required**: schema, ladder_stage, is_real_ceiling, structural_candidates, engine_fit, summary. All other fields optional (validated lenient).

- **`ladder_stage`** — the escalation-ladder state, the single source of truth both `yolo_evaluate` (disposition) and `compute_yolo_state` (halt gate) read so they never disagree: **0** normal · **1** escalate (take `recommended_structural`) · **2** pre-halt consult · **3** honest halt permitted.
- **`structural_candidates[].suggested_action`** ∈ `entry_swap | new_harness | mock | driver | extend | engine_swap`; `why` ∈ `gap_harness_action | code_review | cve_hotspot | uncovered_interesting`. Built from uncovered functions (coverage snapshot `top_unreached_functions`) minus `dead`, annotated with gap `harness_action`s, code-review high/medium findings, and CVE hotspots.
- **`engine_fit.recommendation`** — `add_aflpp_cmplog_slot` when the gap mix is checksum/compare-heavy and cmplog is inactive (else `null`); drives the `engine_swap` candidate + the `slot_engine`/engine lever.
- **`attempted_since_plateau`** / **`consult_since_plateau`** — derived from `events.jsonl` since the last coverage gain (harness-writer dispatches + `structural:<action>:<entry>` tick reasons; planner-consult dispatches). These advance the ladder toward stage 3.

### `state/snapshots/code-review-prescan-<ts>.json` — IMMUTABLE (Tier-1 output)

Produced by `cc_fuzzer_core.prescan.code_review_prescan` (invoked via `scripts/code-review-run.sh` / `cc-fuzzer prescan run`). Deterministic, no LLM. Ranks the target's functions by suspicion score so Tier-2 (Sonnet) reviews the most promising candidates.

```json
{
  "schema": "code-review-prescan/v1",
  "ts": 1779200000,
  "target_root": "/path/to/target",
  "scope": {
    "files_scanned": 47,
    "functions_inventoried": 312,
    "loc_total": 28453,
    "mode": "capped",
    "cap": 50,
    "candidates_selected": 50,
    "not_selected": 262,
    "excluded_paths": ["tests/", "docs/", ...],
    "cve_context_consumed": "fuzz/state/snapshots/cve-context-1779100000.json",
    "recently_changed_files": 18,
    "sast_mode": "auto",
    "sast_attributed_findings": 3
  },
  "sast": {
    "enabled": true,
    "tools": [
      {"tool": "semgrep", "status": "ok", "findings_count": 3,
       "duration_s": 2.1, "rules_source": ["<plugin>/rules/semgrep"]},
      {"tool": "codeql", "status": "skipped: no codeql_db configured",
       "findings_count": 0, "duration_s": 0.0, "rules_source": []}
    ],
    "findings_total": 3,
    "attributed": 3,
    "unattributed": []
  },
  "top_candidates": [
    {
      "file": "src/parser.c",
      "name": "parse_chunk",
      "line_start": 142, "line_end": 198, "loc": 57,
      "suspicion_score": 31,
      "score_breakdown": {"strcpy_call": 5, "memcpy_call": 4,
                          "cve_hotspot_function": 10, "recently_changed": 3,
                          "sast_semgrep_high": 9},
      "pattern_hits": {"strcpy_call": 1, "memcpy_call": 2, "indexed_write": 3},
      "cve_hotspot_match": true,
      "cve_pattern_hints": ["oob_write", "int_overflow"],
      "file_recently_changed": true,
      "sast_hits": [
        {"tool": "semgrep", "rule_id": "toctou-access-then-open",
         "severity": "high", "cwe": ["CWE-367"], "line": 150,
         "message": "access() then open() on same path — TOCTOU race"}
      ]
    }
  ],
  "full_inventory_summary": [
    {"file": "...", "name": "...", "line_start": N, "loc": N, "suspicion_score": N}
  ]
}
```

**Required fields**: schema, ts, target_root, scope, top_candidates.
**Optional fields**: full_inventory_summary, sast. (`sast` is present whenever the prescan ran with SAST not `off`; `top_candidates[].sast_hits` is `[]` when a function had no attributed findings. Both are additive — older readers ignore them.)

**Windowing contract / loud coverage disclosure.** `scope` carries the review-coverage posture so every stage (prescan → run-script → reviewer → merge) agrees on how much was selected and how much was deliberately left out:
- **`mode`** — one of `enums.py` `CR_REVIEW_MODE` = `capped | sweep`. `capped` is the default per-tick posture (top-N candidates, cost-disciplined); `sweep` reviews EVERY inventoried function via batched reviewer dispatch.
- **`cap`** — the integer cap in capped mode, `null` in sweep.
- **`candidates_selected`** — `len(top_candidates)`. In sweep this equals `functions_inventoried` and `top_candidates` is the FULL deterministically-ranked inventory (stable sort: `-suspicion_score, -loc, file, name, line_start`). In capped it is `min(cap, functions_inventoried)`.
- **`not_selected`** — `functions_inventoried - candidates_selected` (functions ranked out of the candidate list).

`--max-functions` accepts an int OR the string `all` (and treats `0` as `all`); negatives are rejected. Internally `all`/`0` ⇒ unlimited (sweep).

### `state/snapshots/code-review-<ts>-w<NN>.json` — IMMUTABLE (sweep window partial)

A PARTIAL code-review snapshot scoped to one reviewer window. The sweep flow fans `top_candidates[start:start+batch_size]` across `ceil(candidates_selected / batch_size)` windows; each `code-reviewer` dispatch writes one `code-review-<ts>-w<NN>.json` covering its slice and does NOT write the consolidated markdown (the merge step owns that). Schema is `code-review/v1` but a partial need only carry `ts`, `scope` (window-scoped, with an honest per-window `candidates_reviewed`), and `findings`; `focus_areas` is optional on a partial. `cc_fuzzer_core.prescan.merge` (via `code-review-run.sh merge-code-review` / `cc-fuzzer prescan merge`) consolidates all partials into the canonical `code-review-<ts>.json`: dedup findings by `cr_hash`, reassign stable `cr<NNN>` ids in `cr_hash` order, aggregate scope, and write the loud markdown. Single-window (capped) mode produces one partial the merge passes through trivially. Validated leniently (no required `focus_areas`).

### cull findings in code-review/v1 (optional integration)

The optional cull integration (`cc_fuzzer_core.integrations.cull`, feature
`cull_intake`, off by default) writes `state/cull/code-review-<ts>.json`, a
`code-review/v1` document mapped from cull's bug-candidate SARIF. It lives
under `state/cull/`, never `snapshots/`, so it cannot become `import-cr`'s
"latest" snapshot; import it by path. Each finding: `cr_hash` = cull's
`candidate_id`; `id` = `cr<NNN>` in cull's rank order (`cull_id` keeps
`cull-<rank>`); `tier_classified` = `cull`; `oracle_kind` = `memory`;
`pattern` from cull's family (CWE-787 `oob_write`, CWE-125 `oob_read`,
CWE-416 `uaf`, CWE-415 `double_free`, CWE-476/690 `null_deref`, CWE-190/191
`int_overflow` only when the result feeds memory), anything else `other`
and left out unless `cull.import_other`. **Confidence**: cull's when it ships
one; otherwise the configurable map (import-cr imports only high/medium):

```json
{"cull": {"confidence_map": {
  "high":   {"max_rank": 5,  "reach_tiers": ["harness"]},
  "medium": {"max_rank": 20, "reach_tiers": ["harness", "indirect"]}}}}
```

`max_rank` is the position in cull's rank order; a cull REPORT (proven) is
always high; everything else is low. Reach tiers map from cull's
reachability label: `input`, `harness` -> `harness`; `entry-point` ->
`indirect`; none -> `none-found`; a record that predates reachability ->
`unknown`.

### `state/snapshots/code-review-<ts>.json` — IMMUTABLE (code-review output)

Produced by the merge step (`cc-fuzzer prescan merge`) from the `code-reviewer` window partials (Tier-2 Sonnet pass); the Tier-3 Opus deep pass edits this same file.

```json
{
  "schema": "code-review/v1",
  "ts": 1779200000,
  "target": "polkit",
  "scope": {
    "files_scanned": 47,
    "functions_inventoried": 312,
    "loc_total": 28453,
    "candidates_reviewed": 50,
    "not_reviewed": 262,
    "coverage_complete": false,
    "mode": "capped",
    "excluded_paths": ["tests/", "docs/", ...]
  },
  "tiers_run": ["prescan", "sonnet"],
  "findings": [
    {
      "id": "cr001",
      "cr_hash": "9f3a1c2b7d8e4f60",
      "status": "candidate",
      "file": "src/polkit/polkitdetails.c",
      "function": "polkit_details_lookup",
      "line_range": [142, 165],
      "pattern": "oob_read",
      "confidence": "high" | "medium" | "low",
      "needs_deep_pass": false,
      "tier_classified": "sonnet" | "opus",
      "evidence": "...",
      "oracle_kind": "memory",
      "trust_boundary_crossed": "none",
      "precondition": "input reaches polkit_details_lookup via the public D-Bus entry",
      "deep_pass_question": "can the OOB read be steered to leak an adjacent secret?",
      "exploitability_hint": "...",
      "fuzzing_recommendation": "...",
      "cve_pattern_match": ["oob_read"],
      "hotspot_match": true
    }
  ],
  "focus_areas": [
    {"rank": 1, "scope": "src/polkit/polkitauthority.c",
     "rationale": "...", "fuzzing_recommendation": "..."}
  ],
  "revisit_passes": [
    {"pass_n": 1, "ts": 1779260000, "lens": "broad:trust_boundary",
     "learnings_used": "gaps frontier in ns__remap_*; cr014 confirmed; cr007 dismissed by poc-builder",
     "new_finding_count": 2}
  ],
  "model_costs": {
    "prescan_tokens_in": 0, "prescan_tokens_out": 0,
    "sonnet_tokens_in": 58200, "sonnet_tokens_out": 6800,
    "opus_tokens_in": 0, "opus_tokens_out": 0,
    "estimated_cost_usd": 0.27
  }
}
```

**Required fields**: schema, ts, target, scope, tiers_run, findings, focus_areas.
**Optional fields**: model_costs, revisit_passes.

**Loud coverage disclosure.** `scope` carries the same coverage posture the markdown header surfaces, written by the merge step (`cc_fuzzer_core.prescan.merge`) so a capped review can never read as a complete audit:
- **`mode`** — `capped | sweep` (`enums.py` `CR_REVIEW_MODE`), carried from the prescan.
- **`candidates_reviewed`** — sum of each window partial's honest per-window `candidates_reviewed`. Even in sweep, if a window under-reviews (token budget within a window), this reflects it.
- **`not_reviewed`** — `functions_inventoried - candidates_reviewed`.
- **`coverage_complete`** — `(mode == "sweep" and not_reviewed == 0)`. True ONLY when a sweep reviewed every inventoried function. Capped reviews (and under-reviewed sweeps) are always `false`.

The markdown `code-review.md` header (written by the merge step) is LOUD in both modes. When `coverage_complete` is false it prints `⚠ COVERAGE: reviewed <candidates_reviewed> of <functions_inventoried> functions (<pct>%). <not_reviewed> functions were NOT reviewed. This is a capped starting map, not a complete audit — re-run /cc-fuzzer:fuzz-review --sweep for full coverage.`; when true it prints `✓ COVERAGE: swept all <functions_inventoried> functions.` `campaign-header.sh` surfaces a one-line `code-review:` digest each tick so the orchestrator sees partial coverage.

**`revisit_passes`** (optional, append-only) — a lightweight log of each adversarial *revisit* the Opus deep pass (`code-reviewer-deep`) ran against this snapshot. A revisit treats the prior findings as PRIORS, not a closed/complete set: it ingests current campaign learnings (coverage gaps, fuzzer-reached vs unreached code, confirmed/dismissed findings, poc-builder verdicts, cmplog evidence, orchestrator-passed context) and hunts for NEW issues under a rotated creative lens — it does not merely re-confirm or re-score the existing list. Each entry: `{pass_n (1-based), ts, lens, learnings_used (short string), new_finding_count}`. The `lens` rotates between **broad** focus (`broad:invariant` system-wide invariants, `broad:stateful` cross-function/stateful sequences, `broad:trust_boundary` trust/privilege boundaries, `broad:protocol` multi-step protocol/state-machine misuse, `broad:differential` metamorphic/differential reasoning) and **narrow** focus (`narrow:frontier` functions at the coverage frontier, `narrow:near_confirmed` code near confirmed/dismissed findings, `narrow:fuzzer_stall` the exact spots the fuzzer keeps bouncing off). Successive revisits READ this list to see which lenses were already tried and pick an under-used one. The point is logic bugs (lead with `oracle_kind` / `trust_boundary_crossed`), not just memory corruption. `cr_hash` dedup keeps a known finding's identity/status stable across revisits, but it MUST NOT suppress discovery — a revisit's value is its *additive* new candidates.

**Per-finding required**: id, cr_hash, status, file, function, line_range, pattern, confidence, tier_classified, evidence.
**Per-finding optional**: needs_deep_pass, oracle_kind, trust_boundary_crossed, precondition, deep_pass_question, exploitability_hint, fuzzing_recommendation, cve_pattern_match, hotspot_match.

- `needs_deep_pass` (boolean) — set by the Sonnet pass to flag a finding for `code-reviewer-deep` (Opus) cross-file taint analysis. It is separate from `confidence`, which is strictly `high | medium | low` and never carries a `needs_deep_pass` value.
- `oracle_kind` (the impact class of the finding — distinct from the finding-level `oracle_type`; see "Oracle naming" below): `memory | authorization | integrity | info_disclosure | state_confusion | logic_other` (mirror of `enums.py` `ORACLE_KIND`). Carried through to `findings.jsonl` by `import-cr`.
- `trust_boundary_crossed` (string) — the trust/privilege boundary the finding would cross if confirmed (e.g. `confidentiality`, `privilege`, `none`).
- `precondition` (string) — what must hold for the bug to be reachable from a public entry point.
- `deep_pass_question` (string) — the specific question the Opus deep pass should answer about this finding.

**`cr_hash`**: a stable content hash (16 hex chars, sha256-prefix) over `file` + `function` + `pattern` + the *normalized* line span (the span rounded to the enclosing function so small line drift across re-runs hashes the same). This is the cross-run dedup key — the *same real bug* keeps a stable `cr_hash` even when the source shifts a few lines or the per-run `cr<NNN>` display id is reallocated. Re-runs dedup on `cr_hash`, not on `id`. When a finding with the same `cr_hash` already exists in the prior snapshot, the new run preserves that finding's `status` rather than resetting it.

**`status`** enum (the **code-review snapshot lifecycle** — `enums.py` `CR_STATUS`, *not* the same vocabulary as the findings.jsonl ledger `status` of `candidate | finding | stale`, even though both fields are named "status"): `candidate` (default — emitted by the code-review pass) | `triaging` (picked up for verification) | `confirmed` (verified against the real target) | `poc` (a PoC bundle exists) | `dismissed` (deep pass or PoC realism gate ruled it out). New code-review findings land as `candidate`. The cr `status` is the snapshot-local lifecycle; once a cr finding is imported into `findings.jsonl` (see `finding/v2` `source`/`cr_ref`) the canonical lifecycle is `findings.jsonl`'s own `status` field.

**Allowed `pattern` values** (mirror of `enums.py` `CR_PATTERN_CLASSES`): the crash bug classes from `cve-patterns.md`'s vocabulary (`oob_write | oob_read | stack_overflow | uaf | double_free | null_deref | int_overflow | divide_by_zero | infinite_loop`) **plus** the logic classes that `code-reviewer` + `import-cr` use (`auth_bypass | access_control | incorrect_validation | missing_validation | canonicalization | state_confusion | toctou_logic | integer_truncation | signedness_logic | parser_differential | roundtrip_mismatch | error_path`). Each maps to a `findings.jsonl` `category` via `enums.py` `cr_to_category()` on import.

**Allowed `confidence` values**: `high | medium | low` (`enums.py` `CONFIDENCE`). `needs_deep_pass` is a separate boolean field, never a confidence value.

**Allowed `tier_classified` values**: `sonnet | opus | cull`. `cull` marks a finding the optional cull integration (`cc_fuzzer_core.integrations.cull`, off by default) mapped from cull's bug-candidate SARIF rather than a model pass; see "cull findings in code-review/v1" above.

**Oracle naming (don't conflate the two)**: the codebase uses two related-but-distinct "oracle" fields:
- **`oracle_type`** — the *detection method*: `crash | invariant | roundtrip | differential | metamorphic` (`enums.py` `ORACLE_TYPE`). This is the canonical field on `findings.jsonl` records and `harness-built` oracle config — *how* a bug was caught.
- **`oracle_kind`** — the *impact class*: `memory | authorization | integrity | info_disclosure | state_confusion | logic_other` (`enums.py` `ORACLE_KIND`). This is the code-review impact field; `import-cr` carries it from a `code-review/v1` finding onto the imported candidate — *what kind of damage* the bug represents.

They answer different questions and are never interchangeable.

**`id` format**: `cr<NNN>` where NNN is zero-padded ≥3 digits — a human-readable *display label*, monotonic within one review run. The `id` is NOT a stable identity: `cr_hash` is the cross-run dedup key. On a re-run, a finding whose `cr_hash` matches a prior-snapshot finding keeps that finding's `status` (and may keep its prior display id); genuinely-new findings get the next `cr<NNN>`.

Validator runs in lenient mode (forward-compat for the schema growing in later releases).

### `state/cve-patterns.md` — REWRITABLE (pattern guidance)

Rendered by `scripts/_lib/cve_patterns.py:render_guidance()` at the tail of `scripts/cve-context-build.sh`. The human/LLM-readable companion to `state/snapshots/cve-context-<ts>.json`. Contains:

- **Top patterns by frequency** — for each bug class observed across the target's CVE history, the historical locations, patch idioms, representative CVEs, generic seed strategies (rule-based), and coverage-target hints.
- **Hotspot locations** — per-file rollups: top affected functions, pattern mix, why-it-matters paragraph.
- **Reference PoCs cached for this campaign** — short list of Tier-A (promoted) and Tier-B (reference-only) PoCs.
- **How agents should use this document** — explicit role guidance for seed-generator / planner / coverage-analyst / mutator.

**Purpose framing (load-bearing)**: the document declares itself as PATTERN guidance, NOT a presence check. None of the listed CVEs are claimed to be present in the current codebase — they're studied to extract failure modes worth probing for NEW bugs in adjacent code.

**Lifecycle**: REWRITABLE, overwritten by every `cve-context-build.sh` run. The structured backing data in the `cve-context-<ts>.json` snapshot remains the immutable record. Consumers should ALWAYS read this markdown when available (it's the cheaper, narrative-driven entry point) and only descend into the JSON when a structured field is needed.

### `state/snapshots/cve-context-<ts>.json` — IMMUTABLE (CVE intelligence)

Produced by `scripts/cve-context-build.sh`. The orchestrator runs the script at COLD start (synchronously, with a 300s timeout); `campaign-planner` reads it to populate the `## Known prior art` plan section, and every downstream specialist (harness-writer, seed-generator, coverage-analyst, reporter) consults it for hotspots and patterns.

```json
{
  "schema": "cve-context/v1",
  "ts": 1779200000,
  "target": "libxml2",
  "nvd_query": "libxml2",
  "fetch_stats": {"total": 167, "with_patch": 89, "parsed": 67, "with_poc": 8},
  "hotspots": {
    "by_file":     [{"path": "parse.c", "cve_count": 12, "top_funcs": ["xmlParseDoc","xmlParseContent"]}],
    "by_function": [{"name": "xmlParseDoc", "cve_count": 6}]
  },
  "pattern_frequency": {"oob_write": 23, "oob_read": 18, "uaf": 12, "int_overflow": 9},
  "patch_idioms":     [{"pattern": "bounds_check_added", "count": 18, "example_cves": ["CVE-2023-1234"]}],
  "time_since_last_high_cve_days": 89,
  "cves": [
    {"id": "CVE-2023-1234",
     "cvss_v3_1": {"vector_string": "...", "base_score": 7.5, "severity": "HIGH"},
     "cwe_id": "CWE-787",
     "description_summary": "OOB write in xmlParseDoc when ...",
     "patches": [{"url":"...", "source":"github", "commit_sha":"...", "repo":"GNOME/libxml2",
                  "files_changed":["parse.c"], "functions_changed":["xmlParseDoc"]}],
     "advisories": [...],
     "raw_references": [...],
     "poc": {"available": true, "tier": "A", "kind": "blob",
             "path": "fuzz/state/cve-cache/CVE-2023-1234/poc/test.xml",
             "source_url": "...", "promoted_to_corpus": true},
     "tags": ["oob_write"], "patch_idioms": ["bounds_check_added"],
     "published": "...", "last_modified": "..."}
  ]
}
```

**Required fields**: schema, ts, target, nvd_query, fetch_stats, hotspots, pattern_frequency, cves.
**Optional fields**: patch_idioms, time_since_last_high_cve_days.

`target` is the campaign's configured `cve.query`; `nvd_query` is the keyword that **actually** ran. NVD's `keywordSearch` ANDs every space-separated term, so an over-specific `target` ("<product> <format> parser config validation …") matches nothing — the builder then auto-broadens to the product token (e.g. `openssl`) and records *that* in `nvd_query`. When the two differ, the query was too narrow; prefer a one-token `cve.query`.

**Per-CVE required**: id, description_summary, patches.
**Per-CVE optional**: cvss_v3_1, cwe_id, advisories, raw_references, poc, tags, patch_idioms, published, last_modified.

**`poc.tier`** is one of `"A"` (auto-promote eligible, same-repo regression-test pattern + data blob), `"B"` (recognised security-org host, retain as reference only), or `"C"` (not downloaded). See the trust evaluator at `scripts/_lib/cve_poc_trust.py` for the exact classification rules. **No PoC URL is fetched until classified**; Tier C is recorded but never downloaded. Tier-B blob promotion to corpus requires explicit `--promote-tier-b` opt-in.

**Cache backing store**: `~/.cache/cc-fuzzer/cve/<sanitized-query>/` (cross-campaign shared) with a `fuzz/state/cve-cache` symlink for inspection. Cache TTL defaults to 30 days; re-runs are idempotent.

Validator runs in lenient mode (consistent with other snapshot files: forward-compat as the schema grows).

### `state/snapshots/delta-<ts>.json` — IMMUTABLE (OPTIONAL)

Produced by `scripts/find-delta-targets.sh`, invoked by `/cc-fuzzer:delta`. **On-demand only** — never auto-generated, never required. The campaign runs fine without this artifact; coverage-analyst simply skips delta weighting when none exists.

Shape:

```json
{
  "schema": "delta-targets/v1",
  "timestamp": 1714789400,
  "range": "main..HEAD",
  "commits": ["abc123def456...", "789abcdef012..."],
  "files_changed": 3,
  "targets": [
    {
      "file": "src/parser.c",
      "function_context": "static int parse_extended_chunk(buf_t *b)",
      "lines_changed": [482, 510],
      "kind": "modified"
    }
  ]
}
```

**Required fields**: schema, timestamp, range, commits, files_changed, targets.

`function_context` may be `null` when git can't determine the enclosing function (no `xfuncname` regex configured for the file's language). `kind` is one of `added | modified | deleted`. `range` accepts any git range syntax `<base>..<tip>` or `<base>...<tip>`.

Lifecycle: immutable once written. The latest file (newest mtime) is the canonical source for the campaign's current "view of what changed". Re-running `/cc-fuzzer:delta` writes a fresh artifact; older ones remain on disk but are not consumed.

**Consumers** (read-only):
- `coverage-analyst` — uses `targets` to boost ranking of recently-changed unreached functions; tags gaps with `reason: delta_target` when appropriate.
- `reporting-agent` — uses `range` to mark each finding's blamed commit as in-range or not in the FINDINGS-REPORT-<target>.md.

### `state/snapshots/concolic-<harness>-<ts>.json` — IMMUTABLE

Produced by `concolic-executor`. Shape:

```json
{
  "schema": "concolic-result/v1",
  "harness": "parser",
  "timestamp": 1714789300,
  "gaps_targeted": ["g001", "g003"],
  "seeds_used": ["fuzz/harnesses/parser/corpus/seed_03.bin"],
  "inputs_generated": 47,
  "inputs_validated": 31,
  "inputs_promoted_to_corpus": 31,
  "symcc_timeouts": 1,
  "symcc_errors": 0
}
```

**Required**: schema, harness, timestamp, gaps_targeted, seeds_used, inputs_generated, inputs_validated, inputs_promoted_to_corpus.
**Optional**: symcc_timeouts, symcc_errors.

### `state/cmplog-dict-<harness>-<ts>.dict` — IMMUTABLE

Produced by `scripts/extract-cmplog-dict.sh`, normally invoked by `coverage-analyst` at the start of each gap-classification run. Plain text, libFuzzer/AFL-format dictionary (one quoted entry per line, with C-style escapes for non-ASCII bytes), prefixed by a `#`-commented provenance header.

This file is where cmplog observations are exposed to the agents. AFL++'s cmplog already feeds these operands back into the fuzzer's mutation queue at runtime via `-c`; the dictionary file additionally exposes them to the LLM agents so they can:

- Classify gaps as `direct_compare` when the operand is already in the dict (cheap, no specialist dispatch).
- Avoid dispatching `concolic-executor` for branches cmplog has already solved.
- Use higher-confidence operand values when crafting targeted seeds (`seed-generator`).

Lifecycle: written by `extract-cmplog-dict.sh`, immutable once written, never modified or deleted by other scripts. The latest one (newest mtime) is the canonical source for this tick. Older ones are kept for trend analysis but not consumed.

If no AFL++ cmplog directories exist (libFuzzer engine, AFL++ launched without `-c`, or AFL++ version too old), the file is still produced but contains only the header explaining why no entries are present. This is normal and expected for libFuzzer campaigns; the dict file's existence is not gated on cmplog actually running.

### `state/FINDINGS-REPORT-<target>.md` — REWRITABLE

Human-readable Markdown report produced by `/cc-fuzzer:report` (the reporting-agent). Replaced atomically (`.tmp`, `mv`). Single canonical version.

There is no JSON schema — this is freeform Markdown. Required H2 sections:

- `## Executive Summary`
- `## Findings` (one H3 per finding, e.g. `### f001 — heap-buffer-overflow`)
- `## Reproducer Commands`
- `## Evidence`
- `## False-Positive Analysis`

The reporting-agent re-runs every reproducer in `findings.jsonl` against the current harness binary before writing this file. Findings are classified as confirmed (still crashes) or false-positive (no longer crashes). Only confirmed findings appear in `## Findings` and `## Reproducer Commands`. Unconfirmed findings appear under `## False-Positive Analysis`.

**Per-finding provenance** (optional): when the project is a git repository, each finding section may carry a "Likely introduced" subsection sourced from `scripts/blame-finding.sh`. Provenance is computed at report-time only — it never lives in `findings.jsonl` (the immutable record), because blame can shift across rebases. Fields: `blamed_commit`, `blamed_date`, `blamed_author`, `blamed_summary`, `function_first_added`, `in_delta_range`, `delta_range`. `in_delta_range` is non-null only when a `delta-*.json` artifact exists at report time. When the project is not a git repository the entire provenance block is omitted; the report is still valid.

Lifecycle: REWRITABLE. May be deleted only by `/fuzz-reset`.

### `state/budget.json` — REWRITABLE

```json
{
  "schema": "budget/v1",
  "campaign_started": "2026-05-03T11:00:00Z",
  "limit_usd": 20.0,
  "spent_usd": 1.47,
  "spent_per_model": {
    "claude-haiku-4-5-20251001": 0.12,
    "claude-sonnet-4-6": 0.85,
    "claude-opus-4-7": 0.50
  },
  "tokens_in": 156000,
  "tokens_out": 41200,
  "last_updated": 1714789234
}
```

### `state/queries.jsonl` — APPEND-ONLY (`query-run/v1`)

One record per self-authored semgrep/CodeQL query run, appended by `cc_fuzzer_core.query.run` (CLI: `cc-fuzzer query run`; used by the `query` branch / `query-analyst`). Fields: `schema`, `engine`, `rule`, `hypothesis` (the question the query asks), `hit_count`, `hits`, `status`, `reason`, `seconds`, `disposition`, `capped`, `dispatch_id`, `at`, and `params` when `rule` names an engine template. Budget comes from the `fuzz-config.json` `query` block.

### `state/snapshots/query-result-<ts>.json` — IMMUTABLE (`query-result/v1`)

The full result of one query run for the tick, written by `cc-fuzzer query run`: the same fields as the `query-run/v1` record plus `schema: "query-result/v1"`, `run_schema: "query-run/v1"` and `ts`.

### `state/delta-sweep.json` — REWRITABLE (`delta-sweep/v1`)

The delta sweep checklist (`cc_fuzzer_core.sweep`; `cc-fuzzer sweep init|show|mark|gate`, the `delta-sweep` skill). `$CC_FUZZER_SWEEP_FILE` overrides the path. Fields: `schema`, `source` (the diff or git range), `created`, `items[]` (each `{id, file, lines, function, sinks[]}`, a sink `{id, line, class, classes, text}`), `verdicts` (item id → `{verdict, reason, ts}`) and `gate` (`{blocks, open_at_block}`, the Stop-hook block counter).

### `fuzz/findings/<id>/.verified` — written once per promotion (`verification-marker/v1`)

The verification marker the write gate checks before a finding directory counts as verified (`cc_fuzzer_core.crash.pipeline`), written atomically as the last act of a promotion. Fields: `schema`, `finding_id`, `reproducer`, `reproducer_sha256`, `binary`, `binary_sha256`, `variant`, `evidence_grade`, `evidence_source`, `classify_verdict`, `stack_hash`, `step`, `status` (must be `confirmed`), `at`, `evidence`.

## Multi-Harness Layout

A campaign targets N entry functions in the same library, each with its own harness binary, corpus, and coverage state, while sharing a single findings DB, plan, and budget. **Every campaign declares `harnesses[]` at COLD (via `scripts/harness-set.sh init`); a single-harness campaign is the degenerate one-entry case.** Adding a harness later (`harness-set.sh add`) simply appends a new entry. Every plugin script and agent reads the campaign's harness set via the helper `_lib/harness-path.sh`.

This section gives the canonical shapes for the per-harness state objects (`harnesses.json`, `fuzz-config/v3`, `fuzzers/v2`, `current/v2`, `finding/v2` `harnesses[]`), the per-harness snapshot filename rules, and the slot↔harness binding. The top-level "Filesystem Layout" tree already shows the on-disk layout.

<details><summary>Filesystem layout (annotated)</summary>

```
fuzz/
├── state/                          # campaign-level shared state
│   ├── schema-version              # "v13"
│   ├── plan.md                     # one plan, ## Targets enumerates harnesses
│   ├── harnesses.json              # harness-set/v1, array of harness-built/v7
│   ├── harness-built.json          # read-only MIRROR of harnesses.json[0]
│   ├── fuzz-config.json            # fuzz-config/v3: harnesses[] + fuzzer_slots[].harness
│   ├── fuzzers.json                # fuzzers/v2: each slot carries `harness`
│   ├── current.json                # current/v2: harnesses[] + active_harness
│   ├── findings.jsonl              # GLOBAL; each finding carries harnesses[]
│   ├── FINDINGS-REPORT-<target>.md    # rewritten by reporting-agent; per-harness breakdowns
│   ├── events.jsonl
│   ├── budget.json                 # campaign-level
│   ├── snapshots/
│   │   ├── coverage-<harness>-<ts>.json      # per-harness; filename prefix
│   │   ├── gaps-<harness>-<ts>.json          # per-harness
│   │   ├── concolic-<harness>-<ts>.json      # per-harness
│   │   ├── delta-<ts>.json                   # campaign-level; tags gaps for all harnesses
│   │   └── plan-<ts>.md                      # campaign-level plan archive
│   ├── cmplog-dict-<harness>-<ts>.dict       # per-harness
│   └── fuzzer-<slot>.{pid,engine,log}        # slot names already unique
│
├── harnesses/                      # per-harness bundles
│   ├── <name-1>/
│   │   ├── harness/                # source + binaries + build.sh + dict.txt
│   │   │   ├── <name-1>_fuzzer.cc
│   │   │   ├── <name-1>_fuzzer
│   │   │   ├── <name-1>_fuzzer_cov
│   │   │   ├── <name-1>_fuzzer_verify
│   │   │   ├── <name-1>_fuzzer_cmplog          (optional)
│   │   │   ├── <name-1>_fuzzer_symcc           (optional)
│   │   │   ├── build.sh
│   │   │   ├── cov_main.c
│   │   │   └── dict.txt                        (optional, harness-local)
│   │   ├── corpus/                 # per-harness; seeds aren't interchangeable across entries
│   │   ├── corpus-quarantine/
│   │   └── coverage/               # per-harness profdata
│   │       ├── default.profraw
│   │       └── default.profdata
│   └── <name-2>/                   # ...same structure
│
└── crashes/                        # GLOBAL — a library bug is one bug regardless of source
    ├── new/                        # filename: <harness>__<sha256>.bin (double-underscore separator)
    ├── known/
    │   └── f<NNN>/
    │       ├── repro.bin
    │       ├── harnesses.txt       # one-line-per-harness mirror of finding.harnesses[]
    │       └── duplicates/         # filenames keep <harness>__ prefix
    ├── flaky/                      # filenames keep <harness>__ prefix
    └── stale/                      # rebuild-invalidated reproducers
```

</details>

### `state/harnesses.json` — REWRITABLE

Schema: **`harness-set/v1`**. The campaign's harness set: a non-empty array of `harness-built/v7` records.

```json
{
  "schema": "harness-set/v1",
  "harnesses": [
    {
      "schema": "harness-built/v7",
      "name": "parser",
      "build_backend": "nix",
      "harness_source": "fuzz/harnesses/parser/harness/parser_fuzzer.cc",
      "harness_binary": "fuzz/harnesses/parser/harness/parser_fuzzer",
      "coverage_binary": "fuzz/harnesses/parser/harness/parser_fuzzer_cov",
      "verify_binary":   "fuzz/harnesses/parser/harness/parser_fuzzer_verify",
      "coverage_tracking": true,
      "cmplog_binary": "fuzz/harnesses/parser/harness/parser_fuzzer_cmplog",
      "cmplog_enabled": true,
      "symcc_binary": null,
      "mutator_source": null,
      "build_script": "fuzz/harnesses/parser/harness/build.sh",
      "dict_files": ["fuzz/dictionaries/png-magic.dict"],
      "entry_function": "parse_extended_chunk",
      "input_encoding": "passthrough",
      "sanitizers": ["address","undefined","fuzzer"],
      "fuzzing_mode": "in_process",
      "target_source": "/abs/path/src/parser.c",
      "target_source_hash": "abc123def4567890",
      "build_command_hash": "0123456789abcdef",
      "harness_attempts": 1,
      "built_at": "2026-05-17T09:00:00Z"
    }
  ]
}
```

**Required**: `schema`, `harnesses` (non-empty array).

Each element is a `harness-built/v7` record (full field reference under "`state/harness-built.json`" above; the `name` + `build_backend` + `nix` fields and the nix sub-object are documented under "Nix Build Backend"). The `name` field is the per-harness identifier; it must be unique within the campaign and match `^[a-z0-9][a-z0-9_-]{0,31}$`. It is referenced from `fuzz-config.json:fuzzer_slots[].harness`, from snapshot filenames, from finding records, and from per-harness paths.

**Writers**: `harness-writer` (via `write-harness-built.sh`), `harness-set.sh` (`init`/`add`/`fallback-backend`/`promote-to-nix`) and `nix-build.sh` (monolithic mode). Each performs an atomic read-modify-write — reads current `harnesses.json`, modifies the targeted entry (or appends a new one for `--add-harness`), writes atomically.

**Mirror file**: `state/harness-built.json` is rewritten to mirror `harnesses[0]` after every change so single-record readers have one stable path. **Do not write to the mirror directly** — the validator detects mirror drift and reports it as an error.

### `state/fuzz-config.json` — `fuzz-config/v3`

```json
{
  "schema": "fuzz-config/v3",
  "fuzz_forks": 2,
  "harnesses": [
    {"name": "parser",  "entry_function": "parse_extended_chunk"},
    {"name": "encoder", "entry_function": "encode_chunk"}
  ],
  "fuzzer_slots": [
    {"slot": "parser-main", "harness": "parser",  "engine": "libfuzzer"},
    {"slot": "parser-afl",  "harness": "parser",  "engine": "aflpp", "role": "secondary", "afl_power_schedule": "explore"},
    {"slot": "encoder-main","harness": "encoder", "engine": "libfuzzer"}
  ]
}
```

**Required**: `schema`, `fuzz_forks`, `harnesses` (non-empty array, each entry has `name` + `entry_function`), `fuzzer_slots`; every `fuzzer_slots[].harness` must reference an existing `harnesses[].name`.

**Per-harness fields** (under `harnesses[]`): `name`, `entry_function`. Optional: `target_source` (defaults to whatever harness-writer infers if absent).

**Validator rule**: `harnesses[].name` matches `^[a-z0-9][a-z0-9_-]{0,31}$` and is unique within the array.

### `state/fuzzers.json` — `fuzzers/v2`

Each slot entry carries a **required** `harness` field naming the harness it fuzzes:

```json
{
  "slot": "parser-main",
  "harness": "parser",
  "engine": "libfuzzer",
  "binary": "fuzz/harnesses/parser/harness/parser_fuzzer",
  "...": "..."
}
```

`launch-fuzzer-slot.sh` resolves `binary` from `harnesses[<harness>].harness_binary`. The `--harness <name>` flag is required at launch. (The full field list is under "`state/fuzzers.json` — REWRITABLE (live manifest)" above.)

### `state/current.json` — `current/v2`

```json
{
  "schema": "cc-fuzzer-current/v2",
  "now": 1714789234,
  "tick_number": 14,
  "active_harness": "parser",
  "harnesses": [
    {
      "name": "parser",
      "harness": {
        "binary":       "fuzz/harnesses/parser/harness/parser_fuzzer",
        "symcc_binary": null,
        "symcc_available": false
      },
      "coverage": {
        "snapshot_file": "fuzz/state/snapshots/coverage-parser-1714789200.json",
        "snapshot_ts":   1714789200,
        "lines_covered": 845, "lines_total": 4613, "line_pct": 18.3,
        "plateau": true, "seconds_since_progress": 1800
      },
      "fuzzer_stats": {
        "execs": 158653, "execs_per_sec": 603, "paths": 890,
        "crashes_total": 7, "new_crashes_since_previous": 0
      },
      "gaps": {
        "latest_report": "fuzz/state/snapshots/gaps-parser-1714789100.json",
        "total_pending": 6, "for_concolic": 2, "for_seedgen": 3,
        "for_harness": 1, "for_mutator": 0, "direct_compare": 0
      },
      "recommendation": {
        "branch": "concolic",
        "reason": "plateau, 2 concolic-eligible gaps, SymCC available"
      }
    },
    {
      "name": "encoder",
      "harness": { ... },
      "coverage": { ... },
      "fuzzer_stats": { ... },
      "gaps": { ... },
      "recommendation": { "branch": "sleep", "reason": "still climbing" }
    }
  ],
  "fuzzers": [
    {"slot": "parser-main",  "harness": "parser",  "engine": "libfuzzer", "pid": "13014", "running": true,  "started_at": "...", "restart_count": 0},
    {"slot": "parser-afl",   "harness": "parser",  "engine": "aflpp",     "pid": "13050", "running": true,  "started_at": "...", "restart_count": 0},
    {"slot": "encoder-main", "harness": "encoder", "engine": "libfuzzer", "pid": "13099", "running": true,  "started_at": "...", "restart_count": 0}
  ],
  "findings": {
    "unique_count": 2,
    "file": "fuzz/state/findings.jsonl",
    "by_harness": {"parser": 2, "encoder": 0}
  },
  "recommendation": {
    "branch": "concolic",
    "reason": "plateau on parser, 2 concolic-eligible gaps, SymCC available",
    "harness": "parser"
  },
  "last_report_at": 1714789999
}
```

**Fields**:
- `active_harness` — the harness whose recommendation the orchestrator should act on this tick. Picked by `update-current.sh` as the harness whose recommendation has the highest priority (see "Tick Discipline" below).
- `harnesses[]` — per-harness state (coverage, fuzzer_stats, gaps, recommendation).
- `recommendation.harness` — which harness this tick's dispatch should target.
- `findings.by_harness` — count of unique findings attributed to each harness (a finding attributed to multiple harnesses counts once per harness).

A campaign with exactly one harness still emits `harnesses[]` (with one element); `active_harness` and `recommendation.harness` are set. The full set of per-tick decision blocks that ride on `current.json` (`yolo_state`, `consult_state`, `tick_coverage`) is documented under "`state/current.json` — REWRITABLE" above.

### `state/findings.jsonl` — `finding/v2`

Each finding carries a **required** `harnesses` array listing every harness that has reproduced this stack hash:

```json
{
  "schema": "finding/v2",
  "id": "f001",
  "stack_hash": "a1b2c3d4e5f6g7h8",
  "harnesses": ["parser", "encoder"],
  "category": "heap-buffer-overflow",
  "...": "..."
}
```

`harnesses[]` is non-empty and every entry is an existing harness name. The full field reference (incl. `status`, `realism_attestation`, `source`/`cr_ref`, oracle fields) is under "`state/findings.jsonl` — `finding/v2`" above.

**In-place edit rule, extended**: when a duplicate crash from harness X arrives for an existing finding f<NNN>, the triager updates the finding line: increment `dedup_count`, update `last_seen`, and if `X` is not in `harnesses[]` append it (rewriting `fuzz/crashes/known/f<NNN>/harnesses.txt` to match), then atomic rewrite.

### Per-Harness Snapshot Filename Rules

All per-harness state files carry the harness name as a filename prefix:

| Artifact | Filename |
|---|---|
| coverage snapshot | `coverage-<harness>-<ts>.json` |
| gaps report | `gaps-<harness>-<ts>.json` |
| concolic result | `concolic-<harness>-<ts>.json` |
| cmplog dictionary | `cmplog-dict-<harness>-<ts>.dict` |

Each per-harness snapshot file additionally carries a top-level `"harness": "<name>"` field. The validator checks that the prefix matches the JSON field and that both reference a declared harness.

`fuzz/state/snapshots/plan-<ts>.md` is **not** per-harness — the plan is campaign-level.
`fuzz/state/snapshots/delta-<ts>.json` is **not** per-harness — delta target weighting applies across the campaign; `coverage-analyst` filters per harness at gap-classification time.

### Crash Lifecycle (per-harness attribution)

The flow in [Crash Lifecycle](#crash-lifecycle-the-canonical-flow) below is the canonical flow. The per-harness attribution deltas are:

**Step 1 (fuzzer detects crash)** — libFuzzer slots write to `./crash-*`, AFL++ slots write to their per-slot staging dir.

**Step 2 (detect-crashes.sh)** — the slot's `harness` field (resolved from `fuzzers.json`) becomes a filename prefix on the staged file:

```
fuzz/crashes/new/<harness>__<sha256>.bin     # double-underscore separator
```

The harness is determined from the slot directory (libFuzzer cwd → slot → harness) or the AFL++ output path. The detect-crashes hook resolves this via the helper `_lib/harness-path.sh slot_to_harness <slot>`.

**Step 3 (update-current.sh)** — `new_crashes_since_previous` is computed per-harness from the prefix. The crash counter under `harnesses[*].fuzzer_stats` is updated for the source harness only.

**Step 5 (crash-triager)** — for each `<harness>__<hash>.bin`:
- Parse the harness prefix.
- Reproduce against `harnesses[<harness>].verify_binary`.
- Compute stack hash from the sanitizer output.
- Look up in `findings.jsonl`:
  - **MATCH (existing finding f<NNN>)**: increment dedup_count, update last_seen, append `<harness>` to `harnesses[]` if not present, rewrite `f<NNN>/harnesses.txt`. Move staged file to `f<NNN>/duplicates/<harness>__<hash>.bin` (prefix retained for forensic value).
  - **NO MATCH (new finding)**: allocate `f<NNN+1>`, initialize `harnesses: ["<harness>"]`, write `harnesses.txt` with that one line, move staged file to `f<NNN+1>/repro.bin`. (The repro file itself has no prefix — `harnesses.txt` carries the source.)

The triager dispatches per-harness verify-binary lookups; a crash from a no-longer-declared harness (e.g. user removed it from `fuzz-config.json` mid-campaign) is moved to `fuzz/crashes/flaky/<harness>__<hash>.bin` with an event `{"event":"crash_orphaned_harness", ...}`.

### Slot ↔ Harness Binding

Every entry in `fuzz-config.json:fuzzer_slots[]` MUST declare a `harness`. The (slot, harness) tuple is the unit of:

- Liveness checking and auto-restart (`check-slot-liveness.sh`).
- Stats attribution (each slot's execs/sec etc. roll up under `harnesses[<harness>].fuzzer_stats`).
- Crash provenance (the harness prefix on staged crash files).

There is no fixed N:1 mapping between slots and harnesses. A campaign may declare 4 libFuzzer slots on a hot harness and 1 AFL++ master on a cold one. AFL++ master/secondary roles are scoped per-harness — each harness has at most one master across its own slots, but two different harnesses each have their own master.

### Plan Structure

`plan.md` has a required `## Targets` section; each harness gets one H3 block with its own `#### Harness` / `#### Seed Strategy` / `#### Dictionaries` / `#### Concolic Strategy` / `#### Coverage Targets` / `#### Out-of-Scope` subsections:

```markdown
## Targets

### parser (entry: parse_extended_chunk)

#### Harness
fuzzing_mode: in_process; sanitizers: address+undefined+fuzzer; ...

#### Seed Strategy
...

#### Dictionaries
...

#### Concolic Strategy
...

#### Coverage Targets
...

#### Out-of-Scope
...

### encoder (entry: encode_chunk)
...
```

Campaign-level sections that remain at top-level: `## Plateau & Dispatch`, `## References`. Optional sections (`## Delta Range`, `## Mutator Notes`, `## Known Caveats`) may be top-level or per-harness as appropriate.

The campaign-planner is the sole writer; specialists `grep` for their own section under the targeted harness. In revise mode the `## Campaign Status & Revisions` block stays at top level.

### Tick Discipline (cost cap)

A multi-harness tick still dispatches **at most one specialist** (across all harnesses). `update-current.sh` selects `active_harness` as the harness with the highest-priority recommendation per a fixed priority table:

```
triage           > restart_fuzzer > fix_instrumentation >
analyze_gaps     > query          > reanalyze_gaps >
concolic         > generate_seeds > mutator > stop > sleep
```

Ties broken by `harnesses[]` declaration order. Other harnesses' recommendations are recorded in `current.json:harnesses[*].recommendation` but not acted on this tick — they get their turn next tick. This keeps cost bounded: a 5-harness campaign does not 5x the LLM cost per tick.

The orchestrator may consult the per-harness recommendations to surface a brief status line to the user, but its dispatch decision is always `recommendation.harness` + `recommendation.branch` at the top level.

### Validation (per-harness checks)

`validate-state.sh` additionally enforces:

- `harnesses.json` is well-formed `harness-set/v1`; `harnesses[]` is non-empty; every `name` matches the slug pattern and is unique.
- `state/harness-built.json` is a field-by-field mirror of `harnesses.json[0]`. Mirror drift is an error.
- `state/harnesses/` does not exist (typo guard — the directory is `fuzz/harnesses/`, not under state).
- For every declared harness, `fuzz/harnesses/<name>/harness/`, `fuzz/harnesses/<name>/corpus/`, `fuzz/harnesses/<name>/coverage/` exist (warn if missing for a harness that has not yet been built).
- Every `fuzz-config.json:fuzzer_slots[].harness` references an existing harness name.
- Every per-harness snapshot file's filename prefix references an existing harness name; the file's `harness` field matches the prefix.
- Every `findings.jsonl` record is `finding/v2`; `harnesses[]` is non-empty; every entry is an existing harness name.
- `fuzz/crashes/new/*` filenames have the `<harness>__<sha256>.bin` shape with a known harness prefix.

---

## Crash Lifecycle (the canonical flow)

This is deterministic. Every crash has exactly one location at any moment.

```
1. Fuzzer detects crash.
   - libFuzzer writes  ./crash-<sha1>  to cwd
   - AFL++ writes      <out_dir>/default/crashes/id:N,sig:M,...
              (where <out_dir> is fuzz/crashes/aflpp-staging by run-fuzzer.sh config)

2. detect-crashes.sh hook (PostToolUse) sees the new file.
   For each new file:
     a. Compute sha256 of file contents → <hash>; resolve the source <harness> from the slot
     b. Hard-link (or copy if cross-fs) into  fuzz/crashes/new/<harness>__<hash>.bin
     c. Leave the original file alone (libFuzzer/AFL++ may still want it)

3. update-current.sh notices files in fuzz/crashes/new/.
   Sets current.json.recommendation.branch = "triage".

4. Orchestrator dispatches crash-triager.

5. crash-triager processes each file in fuzz/crashes/new/:
   For each <harness>__<hash>.bin:
     a. Reproduce against the source harness's verify binary:
        timeout 10 ./fuzz/harnesses/<harness>/harness/<harness>_fuzzer_verify fuzz/crashes/new/<harness>__<hash>.bin
     b. If no crash → mv to fuzz/crashes/flaky/<harness>__<hash>.bin
        Append event: {"event": "crash_flaky", "hash": "<hash>"}
        continue
     c. Compute stack hash from sanitizer output
     d. Look up stack hash in findings.jsonl:
        - MATCH (existing finding f<NNN>):
          - Update finding line in-place: dedup_count += 1, last_seen = now, append <harness> to harnesses[]
          - mv staged file → fuzz/crashes/known/f<NNN>/duplicates/<harness>__<hash>.bin
          - Append event: {"event": "crash_dup", "finding_id": "f<NNN>", "hash": "<hash>"}
        - NO MATCH (new finding):
          - Allocate next ID f<NNN+1>
          - Create dir: fuzz/crashes/known/f<NNN+1>/ (write harnesses.txt with the source harness)
          - mv staged file → fuzz/crashes/known/f<NNN+1>/repro.bin
          - Append finding line to findings.jsonl
          - Append event: {"event": "crash_new", "finding_id": "f<NNN+1>"}

6. fuzz/crashes/new/ is now empty.
   update-current.sh recomputes; recommendation likely becomes "sleep".
```

**Invariants**:
- A file in `fuzz/crashes/new/` has not been triaged.
- A file in `fuzz/crashes/known/<id>/repro.bin` is the canonical reproducer for finding `<id>`.
- A file in `fuzz/crashes/known/<id>/duplicates/` is a redundant input that produces the same stack hash as `<id>`.
- A file in `fuzz/crashes/flaky/` did not reproduce when triaged; not necessarily a non-bug (could be timing-dependent), kept for inspection.

**Hard rules**:
- Never delete crash files. They are evidence. `/fuzz-reset` is the only thing that does, and only with explicit user confirmation.
- Never modify `repro.bin`. The bytes the fuzzer found are sacred.
- Never re-triage files in `fuzz/crashes/known/`. They are settled.

## Oracle-Driven Fuzzing (logic findings)

Coverage-guided fuzzing with sanitizers finds **crashes**: memory-safety violations, aborts, UB. It is structurally blind to **logic bugs** — wrong answers that don't crash (auth bypass, parser differentials, canonicalization mismatches, silent integer truncation, state-machine confusion). These are often the higher-severity, real-world-exploitable bugs. Oracle-driven fuzzing adds the missing oracle: the harness, after driving the input through the target, *checks a property that must hold* and traps (`__builtin_trap()` / `abort()`) when it doesn't. A trap raises a deadly signal, so the existing crash pipeline (detect → triage → findings) carries logic findings end-to-end with only additive schema changes.

### The oracle types

`oracle_type` ∈ `crash | invariant | roundtrip | differential | metamorphic`. The crash oracle is always on; logic oracles are layered on top (sanitizers stay enabled).

| Oracle | The harness checks | Needs a second implementation? |
|---|---|---|
| `crash` | sanitizer / abort fired (implicit, always active) | no |
| `invariant` | a property of the output holds (bounds, ordering, "success ⇒ well-formed", conservation, idempotence) | no |
| `roundtrip` | `consumer(producer(x))` preserves `x` (parse∘serialize, decode∘encode, decompress∘compress) | no |
| `differential` | target and a reference agree on the same input (two libs / prior version / equivalent path) | yes — user-supplied `--reference` |
| `metamorphic` | a relation holds between outputs for *related* inputs `x` and `T(x)` — e.g. an insignificant transform `T` (whitespace, field reorder, equivalent encoding) leaves the result unchanged | no |

`metamorphic` is a relation across **two runs on related inputs** (vs `invariant`'s single-run property); the harness applies a semantics-preserving transform `T`, runs the target on both `x` and `T(x)`, and traps when the relation breaks. It catches canonicalization / normalization bugs without a second implementation.

**Orthogonal: stateful-sequence harnesses.** A *stateful* harness decodes the fuzz input into a **sequence of API operations** (an op-bytecode driven by FuzzedDataProvider) and runs them against one live target object, checking invariants across the sequence (e.g. "get after put returns the put value", "close-after-close is rejected, not a crash"). It reaches order-dependent / state-machine bugs a single-call harness cannot. It is an input-*driving* pattern (`input_encoding: custom`), not a new `oracle_type` — it carries any oracle (`crash` for sanitizer faults across the sequence, `invariant` for the cross-op properties). See `harness-writer` "Stateful-sequence harnesses".

### The accept-gate rule (the crux)

A logic oracle must **never** trap because the target *rejected* the input — rejecting malformed input is correct behavior, not a bug. It traps **only** when, *given the target accepted the input*, the invariant is violated or two oracles diverge. Every oracle harness gates the check on acceptance:

```c
auto parsed = tgt_parse(data, size);
if (!parsed.ok) return 0;                       // rejection is correct — NOT a finding
/* ... run the oracle on the ACCEPTED input ... */
if (!oracle_holds(parsed)) __builtin_trap();    // logic finding
```

This gate is what keeps a logic harness from drowning the campaign in false positives. It is a hard rule for `harness-writer`.

### The oracle marker

Before trapping, an oracle harness prints a structured marker to stderr so the triager can tell a logic-oracle violation apart from a memory crash and read the divergence without re-deriving it:

```
CCFUZZ_ORACLE_VIOLATION oracle=<invariant|roundtrip|differential|metamorphic> property=<property_id>
CCFUZZ_ORACLE_OBSERVED <short printable string>
CCFUZZ_ORACLE_EXPECTED <short printable string>
```

The triager keys on `CCFUZZ_ORACLE_VIOLATION`: present ⇒ logic finding (use `oracle_type`/`property`/`observed`/`expected` to build `divergence` and the property-divergence `stack_hash`); absent ⇒ ordinary crash finding via the normal stack-hash path. The marker plus the deadly signal from `__builtin_trap()` means the standard detect/verify/dedup pipeline carries the finding unchanged.

### Differential execution

`differential` defaults to **subprocess** execution: the reference runs out-of-process (no symbol clash, works for CLI tools), outputs are normalized, and the harness traps on divergence. In-process linking is an opt-in for clean libraries with distinct symbols. Outputs are compared **normalized**, never raw `memcmp` — two correct implementations legitimately differ in in-memory layout; the comparison function (named in `oracle.comparison`) canonicalizes first.

### Reference sourcing

The comparison oracle for `differential` is **user-supplied** via `/cc-fuzzer:campaign --reference <cmd|path|nix-attr>`. Without a `--reference`, the planner will not select `differential`; it falls back to `roundtrip`/`invariant`/`crash`.

### Oracle selection

The `campaign-planner` auto-selects oracle(s) from the prescan's `oracle_candidates` (inverse pairs → `roundtrip`; validation/auth gates → `invariant`/`differential`) and the target shape, recording the choice in `plan.md ## Oracle`. `/cc-fuzzer:campaign --oracle <type>` forces a specific oracle. Default with no signal and no `--reference` is `crash`.

### COLD oracle smoke-test

Before a campaign with a logic oracle launches, `scripts/oracle-smoke-test.sh` (the orchestrator's COLD "VALIDATE ORACLE" step, between SEED and LAUNCH) validates the oracle cheaply: it runs the **seed corpus** (known-good inputs) through the `verify_binary` and watches for the oracle marker. Because the accept-gate only emits the marker on an *accepted* input, a marker on a seed means the target accepted an ordinary valid input yet the oracle property still failed — the smoking gun for a mis-specified oracle.

- **No trip** → launch (the common case; native runs, no LLM).
- **Trip** → the tripping seed(s) are staged into `fuzz/crashes/new/` and the orchestrator dispatches `crash-triager` **before launch**. The triager's oracle-validity gate (below) decides bad-oracle vs genuine-early-finding — so a real day-0 logic bug is recorded rather than discarded, and a bad oracle is killed (harness-correction → rebuild crash-only) before any fuzzing cycles are spent. Skipped when the oracle is `crash`, no `verify_binary` exists, or the corpus is empty (the last two warn: "oracle unvalidated").

This converts "discovered after the fuzzer floods the triager" into "discovered at COLD time, adjudicated once," reusing the existing triage gate rather than inventing new judgment.

### Triage: the oracle-validity gate

For a logic finding, the triager's false-positive filter **inverts**. Instead of "is this a harness artifact?", it asks **"is the oracle itself wrong?"** — did the harness assert a property the target's contract never actually guarantees? (E.g. asserting key-order preservation across a round-trip when the format explicitly does not promise it.) A finding survives only if the violated property is genuinely required by the target's documented/intended contract. The triager records logic findings via `findings.sh add` with `ORACLE_TYPE` / `DIVERGENCE` set in the environment and `stack_hash` = the property-divergence hash.

### Differential: two divergence properties

A `differential` harness checks two properties, both respecting the accept-gate:
- `value_divergence` — both implementations accept the input but their **normalized** outputs differ. High-confidence semantic disagreement.
- `accept_divergence` — the implementations disagree on validity (one accepts, one rejects). The parser-differential class (request smuggling, filter/WAF bypass, auth evasion). The triager scrutinizes whether the disagreement is a real bug or **both-valid latitude** the spec leaves undefined (e.g. duplicate-key handling) — the latter is an oracle false positive.

Comparison is always **normalized**, never raw `memcmp`. The reference is user-supplied (`--reference`), not built by cc-fuzzer; the harness reads it from `CCFUZZ_REFERENCE_CMD` at runtime with the plan's value compiled in.

### UBSan integer/implicit-conversion suite

Beyond ASan+UBSan, the fuzzing and verify builds can opt into `-fsanitize=integer,implicit-conversion` — the checks that catch **silent numeric corruption** (unsigned wraparound, implicit truncation of a wider value into a narrower one feeding a length/index). These are an *extension of the crash oracle*: a violation prints `runtime error:` / a UBSan SUMMARY and is triaged through the normal stack-hash path, recorded as `ubsan-implicit-conversion` / `ubsan-integer` (the `ubsan-<kind>` category) or the `integer-truncation` logic class.

Gated, because `-fsanitize=integer` flags *defined* unsigned wraparound that is frequently intentional (hashing, counters, ring buffers):
- Enable only when the target shape warrants it (length/size arithmetic on attacker-controlled values) — the planner decides.
- The harness writes a UBSan **suppressions allowlist** (`fuzz/harnesses/<name>/harness/ubsan-int.supp`, `UBSAN_OPTIONS=suppressions=…`) and/or `__attribute__((no_sanitize("integer")))` notes for known-intentional wrap sites, so the signal isn't drowned.
- Built with `-fno-sanitize-recover=integer,implicit-conversion` so a surviving violation is a hard, deduplicable signal rather than a logged-and-continued warning.
- Recorded by adding `integer` / `implicit-conversion` to the harness record's `sanitizers[]`.

## Concurrency Rules

- **Single writer per file.** Every state file has exactly one writer (one script or one agent). No locking needed because there are no concurrent writers by design — except `events.jsonl`, whose one writer (`cc_fuzzer_core.events`) is called from several processes (`events.sh`, the `SubagentStop` ledger hook, core subsystems) and holds an exclusive `flock` on the file for each append.
- **Atomic replacements.** REWRITABLE files are written to `<file>.tmp` then `mv`'d into place.
- **Append safety.** APPEND-ONLY files use `>>` from a single process. `events.jsonl` is written only through `cc_fuzzer_core.events` (`events.sh` for the orchestrator, `cc-fuzzer ledger append` for the host hook); `findings.jsonl` is written only through `findings.sh` / `cc-fuzzer findings` (crash-triager adds and dedups; poc-builder promotes).
- **No subagent ever writes to another's files.** The orchestrator doesn't touch `findings.jsonl`.

## Nix Build Backend

### Build Backend Commitment

Each harness record in `harnesses.json` carries `build_backend: "nix" | "legacy" | "script" | "clang" | "oss-fuzz"`. Once written it can only change via `scripts/harness-set.sh fallback-backend` or `scripts/harness-set.sh promote-to-nix`. Agents and orchestrators must **never** modify this field as a side-effect of a normal rebuild.

**Discriminator rule:** `harness-writer` sets `build_backend` on first build only. Decision: if `$CC_FUZZER_FHS=1` AND `fuzz/nix-deps.nix` exists AND all nix variants build successfully → `"nix"`. Otherwise → `"legacy"`. After first build, the committed value is honored on every rebuild.

### `state/nix-build-log.jsonl` — APPEND-ONLY (nix build audit)

```json
{"schema":"nix-build/v1","id":"nb_0001","ts":"2026-05-26T16:00:00Z","tick_number":0,"harness":"parser","variant":"fuzzer","event":"attempt_ok","drv_hash":"abc...","store_path":"/nix/store/abc...-parser-fuzzer","out_link":"fuzz/harnesses/parser/harness/parser_fuzzer","nix_deps_hash":"7f8e...","flake_rev":"abc123...","duration_ms":14820,"cache_hit":true,"fallback_record_id":null}
```

`event` is one of: `attempt_start`, `attempt_ok`, `attempt_fail`, `terminal_fallback`, `reconstruct_ok`. Written by `scripts/nix-build.sh` only. Included in the `/fuzz-reset` backup tarball (`fuzz/reset-backup-<ts>.tar.gz`).

**Required fields**: schema, id, ts, harness, variant, event. All others optional.

### `state/nix-fallback-log.jsonl` — APPEND-ONLY (backend demotion audit)

```json
{"schema":"nix-fallback/v1","id":"nf_0001","ts":"2026-05-26T15:30:00Z","tick_number":0,"harness":"vendor","phase":"cold","reason":"external_blob_dependency","reason_class":"blocker","decided_by":"harness-writer","evidence":{"kind":"nix_build_error","summary":"vendor SDK download gated by EULA","log_path":"fuzz/state/nix-build-log.jsonl","log_record_id":"nb_0003"},"remediation_hint":{"audience":"plugin_user","category":"informational","human_message":"Legacy build.sh used; vendor SDK cannot be reproduced under Nix.","machine_hints":{}}}
```

**`reason` closed enum** (`harness-set.sh fallback-backend` rejects any other value):
- `unfree_license_blocked` — required package is unfree and policy refuses it
- `no_nix_expr_for_target` — no working `.nix` expression exists for this target yet
- `platform_unsupported` — target requires a platform Nix cannot provide
- `external_blob_dependency` — build requires a non-reproducible vendor blob
- `host_lockfile_required` — build depends on system-level host state
- `manual_override` — user explicitly invoked `harness-set.sh fallback-backend`

Any nix failure that doesn't map to one of the above is a **hard refuse** — campaign halts; no silent demotion.

**Required fields**: schema, id, ts, harness, phase, reason, reason_class, decided_by, evidence, remediation_hint.

### `state/nix-environment-issues.json` — REWRITABLE (env reconciliation)

```json
{"schema":"nix-environment/v1","checked_at":"2026-05-26T16:00:00Z","campaign_commitment":{"any_harness_nix":true,"nix_harnesses":["parser"],"legacy_harnesses":[]},"environment":{"cc_fuzzer_fhs":false,"nix_binary_on_path":true,"fuzz_nix_deps_present":true,"flake_rev_runtime":null},"issues":[{"id":"env001","severity":"error","code":"fhs_shell_absent","affected_harnesses":["parser"],"summary":"Campaign committed to build_backend=nix but $CC_FUZZER_FHS is unset.","audience":"plugin_user","remediation":{"category":"reenter_dev_shell","human_message":"Re-enter the cc-fuzzer Nix dev shell: exit Claude, run 'nix run $CLAUDE_PLUGIN_ROOT#claude'.","fix_locus":"user_shell"}}]}
```

Written by `scripts/nix-env-reconcile.sh` at every session start. Empty `issues[]` = compatible. Orchestrator refuses to tick on `severity:"error"` issues for nix-committed harnesses.

**`code` closed enum**: `fhs_shell_absent`, `nix_binary_missing`, `nix_deps_missing`, `nix_deps_drift`, `flake_rev_drift`, `store_path_gc`, `manifest_drift`, `tool_missing`.

### `harness-built/v7` — the `nix` sub-object

The full `harness-built/v7` field reference is under "`state/harness-built.json`" above. This section documents the `build_backend` field's `nix` companion sub-object (required when `build_backend == "nix"`, forbidden when `legacy`):

```json
{
  "schema": "harness-built/v7",
  "name": "parser",
  "build_backend": "nix",
  "build_backend_decided_at": "2026-05-26T14:00:00Z",
  "build_backend_decided_by": "harness-writer",
  "nix": {
    "manifest_path": "fuzz/harnesses/parser/nix/manifest.json",
    "manifest_hash": "8e9a1c2b3d4e5f60",
    "variants": {
      "fuzzer":  {"nix_file":"fuzz/harnesses/parser/nix/fuzzer.nix",   "store_path":"/nix/store/abc...", "out_link":"fuzz/harnesses/parser/harness/parser_fuzzer",       "drv_hash":"abc..."},
      "cov":     {"nix_file":"fuzz/harnesses/parser/nix/coverage.nix", "store_path":"/nix/store/def...", "out_link":"fuzz/harnesses/parser/harness/parser_fuzzer_cov",   "drv_hash":"def..."},
      "verify":  {"nix_file":"fuzz/harnesses/parser/nix/verify.nix",   "store_path":"/nix/store/ghi...", "out_link":"fuzz/harnesses/parser/harness/parser_fuzzer_verify","drv_hash":"ghi..."}
    },
    "flake_rev_used": "abc123def456",
    "nix_deps_hash": "7f8e9d0a1b2c3d4e"
  }
}
```

When `build_backend=="legacy"`, `nix` must be absent. `harness_binary`/`coverage_binary`/`verify_binary` are regular files (build.sh) or symlinks to store paths (nix).

**Monolithic form (`nix.mode == "monolithic"`).** For a whole-library target built by the project's own derivation (see "Nix Build Manifest" below + `references/nix-monolithic.md`), the `nix` sub-object uses a flat shape instead of per-variant `variants{}`:

```json
"nix": {
  "mode": "monolithic",
  "derivation": {"flake_attr": ".#fuzzers"},
  "store_path": "/nix/store/...-fuzzers-cov",
  "manifest_path": "fuzz/harnesses/<name>/nix/manifest.json",
  "manifest_hash": "294c4c8feb6d9237",
  "built_at": "2026-05-27T21:16:49Z"
}
```

In monolithic mode `nix-build.sh` writes the record itself (binary paths + `coverage_dso` + this sub-object); the per-harness `promote-to-nix` / `write-harness-built.sh` steps are not used. `coverage_dso` (below) carries the instrumented `.so` paths llvm-cov needs.

### Nix Build Manifest (`fuzz/harnesses/<name>/nix/manifest.json`)

Input to the build, not campaign state. Written by `harness-writer`, read by `nix-builder`. Shape:

```json
{
  "schema": "nix-build-manifest/v1",
  "generated_by": "harness-writer",
  "harness": "parser",
  "target_source": "/abs/path/src/parser.c",
  "target_extra_sources": [],
  "harness_source": "fuzz/harnesses/parser/harness/parser_fuzzer.cc",
  "cov_main": "fuzz/harnesses/parser/harness/cov_main.c",
  "out_prefix": "fuzz/harnesses/parser/harness",
  "variants": {
    "fuzzer":   {"enabled": true, "sanitizers": ["address","undefined","fuzzer"]},
    "coverage": {"enabled": true},
    "verify":   {"enabled": true},
    "cmplog":   {"enabled": true},
    "symcc":    {"enabled": false}
  },
  "extra_compile_flags": [],
  "extra_link_flags": [],
  "extra_pkgconfig_modules": [],
  "mocks": []
}
```

`generated_by: "user-edit"` signals nix-builder to treat the file as authoritative and not overwrite without `--force`.

**`build_mode`** (optional, default `"per_harness"`) selects how the harness is built:

- `"per_harness"` — the shape above: `nix-build.sh` generates per-variant `.nix` files and compiles `target_source` + harness with the FHS clang.
- `"monolithic"` — a whole **instrumented library** built by the project's OWN derivation (e.g. a large shared library produced by the project's own build). `target_source`/`harness_source`/`cov_main` are NOT required; instead declare:

```json
{
  "schema": "nix-build-manifest/v1",
  "harness": "transport-match",
  "build_mode": "monolithic",
  "derivation": { "flake_attr": ".#fuzzers" },
  "outputs": { "fuzzer": "bin/fuzz-transport-match", "coverage": "bin/fuzz-transport-match", "verify": "bin/fuzz-transport-match" },
  "coverage_dso": [ "lib/libproject-shared.so" ]
}
```

- `derivation` — `{"flake_attr": "<attr>"}` (built via `nix build`) OR `{"file": "<path>", "attr": "<attr>"}` (built via `nix-build <file> -A <attr>`).
- `outputs` — variant → out-subpath within the build result; each is symlinked into the bundle as `<harness>_fuzzer[_cov|_verify]`. Omit a variant to skip it.
- `coverage_dso` — out-subpaths of instrumented `.so`s; resolved to absolute store paths and recorded on the harness record so `snapshot-coverage.sh` passes them to `llvm-cov` as `-object`.

Monolithic builds require the harness to be **already registered** in `harnesses.json` (the build updates that record), do **not** require `CC_FUZZER_FHS=1`, and must build with cc-fuzzer's pinned toolchain (`ccfuzzer.lib.${system}.clangStdenv`) or coverage breaks — see `references/nix-monolithic.md`.

## Validation

`scripts/validate-state.sh` (`cc-fuzzer schema validate`) runs **strict** validation:

- Every JSON file must have a `schema` field matching a known schema name and version.
- Every required field per schema must be present.
- Enumerated values (finding category/exploitability/status, code-review status/pattern/confidence/oracle_kind, `recommendation.branch`, slot engine/role/power schedule, `fuzzing_mode`, feature flags) must be valid.
- **Any unrecognized field is an error.** This forces explicit schema bumps.
- Filesystem layout must match the spec — no retired singular paths (`fuzz/harness/`, `fuzz/corpus/`), no legacy crash paths (`known-crashes/`, `state/crashes/`, `out/default/crashes`), no timestamped snapshot files outside `snapshots/`.

When validation fails, the orchestrator refuses to operate and prints the validation report. The user must either:
- Fix the issue manually
- Run `/fuzz-reset` to wipe state (this is the only recovery from a schema-version mismatch — the plugin requires v13 and there is no migration path)

## Migration Policy

There is no migration path. `state/schema-version` must equal `v13` or the validator fails. Recovery is `/fuzz-reset` then `/cc-fuzzer:campaign` to start fresh.

## Subagent Compliance

Each subagent's write scope:

- **campaign-planner** is the only writer of `fuzz/state/plan.md` and `fuzz/state/snapshots/plan-<ts>.md`. Operates in two modes: fresh (COLD start, no prior plan) and revise (mid-campaign, `/fuzz-plan` invoked with an existing plan). In revise mode it always archives the prior `plan.md` to `snapshots/plan-<ts>.md` before replacing. Harness-locked decisions are restated verbatim from `harness-built.json` and cannot change without `/cc-fuzzer:campaign --reset`.
- **harness-writer** writes `harnesses.json` (via `write-harness-built.sh`; `harness-set.sh` and monolithic `nix-build.sh` also update it); it writes harness artifacts under `fuzz/harnesses/<name>/harness/`, not arbitrary paths. Builds both fuzzing binary and coverage binary by default. Reads `fuzz/state/plan.md` for harness layout decisions.
- **seed-generator** writes to `fuzz/harnesses/<name>/corpus/` for promoted seeds, `fuzz/harnesses/<name>/corpus-quarantine/` for unvalidated.
- **mutator** writes `mutator.c` to `fuzz/harnesses/<name>/harness/`.
- **coverage-analyst** writes `gaps-<harness>-<ts>.json` to `fuzz/state/snapshots/`. Filename ts must equal the `timestamp` field; the filename prefix and the `harness` field must agree.
- **concolic-executor** writes to `fuzz/harnesses/<name>/corpus-quarantine/` first, validates, then promotes to `fuzz/harnesses/<name>/corpus/`. Status JSON to `fuzz/state/snapshots/concolic-<harness>-<ts>.json`.
- **crash-triager** adds and dedups `findings.jsonl` entries through `findings.sh` (poc-builder promotes them through `findings.sh promote`). Moves crash files between `fuzz/crashes/new/`, `fuzz/crashes/known/<id>/`, and `fuzz/crashes/flaky/` per the lifecycle above.
- **fuzz-orchestrator** writes `events.jsonl` (via `events.sh` only). The host's `SubagentStop` hook (`hooks/ledger-append.sh`) also appends `agent_call` rows (`source: host-hook`) through `cc-fuzzer ledger append`. Reads `current.json` only on warm ticks.
- **reporting-agent** is the only writer of `fuzz/state/FINDINGS-REPORT-<target>.md`. It must also invoke `${CLAUDE_PLUGIN_ROOT}/scripts/update-current.sh` after writing.

If a subagent needs to write somewhere this document doesn't permit, the document must be updated first, then the agent. Not the other way around.

## Plugin Read-Only Rule

**No subagent may modify files under `${CLAUDE_PLUGIN_ROOT}/`.** This includes scripts, agent prompts, hook configs, and STATE_SCHEMA.md itself. The plugin is read-only at runtime; only `/plugin update` or upstream changes update plugin files.

If a subagent encounters a bug in a plugin script (e.g. `snapshot-coverage.sh` produces wrong output), the correct response is:

1. Document the bug clearly: what was expected, what happened, repro steps.
2. Write the report to `fuzz/state/plugin-issues.md` (append, never replace).
3. Surface it to the user: "I found a bug in plugin script X. I have NOT patched it. Should I (a) work around it locally for this campaign, (b) wait for a plugin update, or (c) something else?"
4. Stop. Do not modify the plugin file.

The reason: plugin files are reinstalled by `/plugin update`. Any in-place patches silently disappear, leaving the user with a campaign whose fixes evaporated. Working around in `fuzz/` is fine; modifying `${CLAUDE_PLUGIN_ROOT}/` is not.

This rule applies to all subagents without exception.
