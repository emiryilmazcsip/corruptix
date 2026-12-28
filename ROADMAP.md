# Corruptix roadmap

## v0.1.0 — Functional foundation

- [x] Set up the Python 3.12 package, uv lockfile, CLI, and quality tooling.
- [x] Add configuration, structured logging, and explicit application errors.
- [x] Define versioned Artifact and EvidenceItem models.
- [x] Safely ingest bounded UTF-8 diagnostic text and identify content with SHA-256.
- [x] Detect a basic AddressSanitizer report and report metadata through the CLI.
- [x] Add synthetic fixtures and tests for accepted and rejected inputs.
- [x] Document installation, architecture, limitations, and CI.

## v0.2.0 — Deterministic diagnostic analysis

- [x] Add an AddressSanitizer parser with source provenance, diagnostic categories, and `UNKNOWN` when evidence is insufficient.
- [x] Add StackFrame, Finding, DiagnosticReport, AnalysisResult, and CrashCluster models and JSON/Markdown reports.
- [x] Add opt-in local SQLite metadata persistence and heuristic duplicate grouping.

## v0.3.0 — Optional local interpretation

- [x] Add opt-in local Ollama inference with a replaceable provider, structured responses, evidence checks, redaction, timeout handling, and deterministic fallback.

## v0.4.0 — Research benchmark foundation

- [x] Add labeled synthetic development and held-out fixtures with content-hash manifests and experiment configurations.
- [x] Add deterministic, AI-only, and hybrid benchmark modes with measured classification, abstention, resource, deduplication, and consistency metrics.
- [ ] Add human claim-support annotations before reporting semantic unsupported-claim rate.

## v0.5.0 — Typed AI claim verification

- [x] Label parsed stack frames as access, free, allocation, or other frames.
- [x] Replace free-form AI claims with typed facts and exact evidence checks.
- [x] Add regressions for wrong citations, values, and frame roles observed during real-log review.
- [x] Provide a human annotation schema and empty template without inventing labels or metrics.
- [ ] Collect independently reviewed claim-support labels before reporting semantic unsupported-claim rate.

## v0.6.0 — Real-report review foundation

- [x] Review one actual local Qwen response for each of two public full ASan logs against its cited lines, recording limits separately from benchmark metrics.
- [x] Export compact local JSON review packets linking accepted claims to the evidence from the same analysis run.
- [ ] Assemble a larger rights-cleared real-report dataset with independently reviewed labels, frozen development and held-out splits, and content hashes.
- [ ] Collect independent claim-support annotations and measure semantic unsupported-claim rate.
- [ ] Repeat deterministic, AI-only, and hybrid experiments on the real dataset and report measured results with hardware, model, and prompt versions.

## v0.7.0 — Local fuzzing and coverage foundation

- [x] Run one explicitly selected trusted libFuzzer target with bounded arguments, a fresh local run directory, and a copied seed corpus.
- [x] Capture bounded target output and crash artifacts, and route ASan text through existing triage services.
- [x] Read existing LLVM coverage JSON and report source-line and available branch coverage without executing imported reports.
- [x] Include an educational C++ harness and cross-platform Python subprocess and coverage-parser tests.
- [ ] Validate the full Clang/libFuzzer/llvm-cov workflow on WSL2 and a compatible native Windows LLVM installation.
- [ ] Add coverage comparison across runs after real-toolchain behavior is confirmed.

## v0.8.0 — Terminal navigation

- [x] Add a red CORRUPTIX banner and interactive numbered menu with guided prompts.
- [x] Reuse the existing commands for menu actions and preserve machine-readable output for direct commands.
- [x] Cover navigation, return after errors, paths with spaces, EOF, fuzz confirmation, and terminal color behavior.
- [x] Correct the Windows mypy platform guard reported by v0.7.0 CI.

## v0.8.1 — Terminal evidence inspection

- [x] Add menu option 10 and `analyze --details` for access observations and separate access, free, allocation, and other frames.
- [x] Show log-line provenance, source locations, and evidence IDs with literal, bounded terminal rendering.
- [x] Test missing information, terminal control removal, format conflicts, and menu navigation.

## Later research milestones

- Add UBSan and GDB transcript parsers, then shared-service local API and dashboard.
- Add database migrations before evolving the SQLite schema.

Features and research metrics will be documented only after implementation and measurement.
