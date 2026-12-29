# Changelog

## 0.8.2

- Make terminal details compact by default, preferring up to three source frames per main stack with a top-frame fallback and visible omitted counts.
- Add `--details --full-stack` and a menu prompt to restore all parsed frames and original frame excerpts.
- Record the user's successful WSL2 LLVM coverage and educational crash workflow, and define remaining v1.0 release gates in the roadmap.

## 0.8.1

- Add `analyze --details` and menu option 10 to view the faulting access, categorized stacks, original evidence excerpts, report lines, and evidence IDs in the terminal.
- Render imported diagnostic text literally and remove terminal controls; mark missing fields and bound long displayed excerpts.
- Preserve JSON, Markdown, and review JSON formats; reject combining them with the terminal detail format.

## 0.8.0

- Add a red CORRUPTIX banner and numbered terminal menu on interactive startup or `corruptix menu`.
- Guide users through existing analysis, local AI, fuzzing, coverage, setup, history, duplicate grouping, and benchmark commands; return to the menu after actions and handled errors.
- Preserve direct commands and JSON output; show help without prompts for redirected input/output.
- Fix Windows mypy errors in the platform guard for Linux process cleanup found in v0.7.0 CI.

## 0.7.0

- Add an opt-in, single-target local libFuzzer runner with copied seed inputs, run limits, bounded output, crash artifact hashes, and ASan log triage.
- Add read-only analysis of `llvm-cov export` JSON for source-line and available branch coverage.
- Add a safe educational C++ harness and document Linux, WSL2, and Windows PowerShell workflows.
- Keep real-dataset model benchmarking and full LLVM toolchain validation outstanding.

## 0.6.0

- Add `analyze --ai --review-json` to join accepted typed claims to cited source lines in one local run, with bounded, best-effort redacted excerpts.
- Record a preliminary review of two public full ASan logs and the user's actual Qwen2.5-Coder 7B output without reporting benchmark accuracy.
- Keep independent claim-support annotation and held-out real-report evaluation as outstanding research work.

## 0.5.3

- Treat the summary hypothesis marker as an application-owned label, so a model-supplied false or null value cannot imply a verified explanation or force a fallback by itself.
- Keep all typed claim, citation, classification, and missing-information checks unchanged.

## 0.5.2

- Ask Ollama for a simple JSON object to avoid a complex generation grammar; keep full Pydantic and evidence validation after inference.
- Raise the local model inactivity timeout from 30 to 120 seconds.
- Include bounded, input-free validation messages so a rejected claim identifies the rule it violated.

## 0.5.1

- Shorten AI prompts and limit responses to three typed claims after real Qwen runs reached the previous output-token cap.
- Raise the bounded local generation cap to 768 tokens and report schema error locations and types without exposing raw model text.

## 0.5.0

- Label access, free, allocation, and other ASan stack frames with source-linked roles.
- Replace free-form AI claim text with typed facts checked against the exact cited header, access line, or stack frame.
- Keep explanatory summaries as unverified hypotheses and fall back on incorrect typed facts or citations.
- Add synthetic regressions based on two public ASan logs and a template for future human claim-support annotations.

## 0.4.3

- Preserve allocation and free stack section headings as source-linked evidence.
- Show bounded allocation and free stack context to local AI and reject missing-site claims when those sites are reported.
- Exclude irrelevant free-site requests from non-free diagnostics.
- Require an evidence-linked AI claim before accepting an interpretation.

## 0.4.2

- Clarify AI-only classification instructions for explicit ASan ERROR categories using development results.
- Record the prompt version in benchmark results so experiments can be compared accurately.

## 0.4.1

- Restrict AI missing-information schema choices using facts already present in the report.
- Record per-run AI fallback reasons and distinguish accepted-only model accuracy from fallback-inclusive policy accuracy.
- Give specific local Ollama timeout, HTTP, connection, and schema failure messages.

## 0.4.0

- Restrict AI missing-information output to structured categories and reject claims that known access location or address is missing.
- Add reproducible local benchmark manifests and experiment configs for deterministic, AI-only, and hybrid modes.
- Measure classification, abstention, latency, observed memory, duplicate grouping, reference validity, and repeated-run consistency from actual runs.
- Keep semantic unsupported-claim rate null until human claim labels are available.

## 0.3.0

- Add opt-in local Ollama interpretation through a replaceable provider interface.
- Redact common private values from bounded evidence prompts and track model and prompt version.
- Validate structured model output, evidence references, classification consistency, and restricted security-impact language; retain deterministic results on failure.

## 0.2.0

- Parse ASan categories, memory access lines, and stack frames with source-line evidence IDs.
- Classify recognized reports deterministically and abstain with `UNKNOWN` when evidence is insufficient.
- Add JSON and escaped Markdown analysis reports.
- Add opt-in local SQLite metadata history and heuristic duplicate grouping.

## 0.1.1

- Add native Windows PowerShell support for diagnostic text ingestion and test on Windows in CI.
- Reject Windows junctions as well as symbolic links in input paths.

## 0.1.0

- Initial local CLI, safe bounded ingestion, basic AddressSanitizer detection, versioned artifact and evidence models, tests, and project documentation.
