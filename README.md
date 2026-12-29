# Corruptix

**From crash to cause.**

Corruptix is an open-source, local-first framework for local fuzzing and analysis of existing memory diagnostic reports. v0.8.2 adds compact terminal evidence inspection with optional full stacks to the red menu, libFuzzer runner, LLVM coverage analysis, AddressSanitizer crash triage, optional Ollama interpretation, and research benchmark workflow.

Author: Emir T. Yilmaz.

## Interactive terminal menu

Run `uv run corruptix` in PowerShell, Windows Terminal, Linux, or WSL2 to open a red CORRUPTIX welcome screen. Enter an option number and press Enter to analyze a report, use local AI, run a trusted fuzz target, read coverage, check setup, view history or duplicate groups, or run a benchmark. Enter file paths when prompted; paths with spaces are supported, including pasted quoted paths. A blank path returns to the menu. Press `0` or Ctrl+C to exit. Fuzzing requires confirmation before the selected executable runs.

`uv run corruptix menu` explicitly opens the same menu. Standard commands and `--help`, `--version`, and JSON output work directly. When input or output is redirected, running without a command shows help and does not prompt. Colors follow terminal capabilities and `NO_COLOR`. On a narrow terminal the banner becomes a compact CORRUPTIX title.

Choose **10 — Inspect crash evidence** and enter a log path, such as `runs/menu-crash-1/fuzz.log`, to see the access kind and size, header and access evidence, and separate access, free, and allocation stacks. Each observation includes its input-log line and evidence ID. The direct equivalent is `uv run corruptix analyze FILE --details`; it also works with `--ai`. Referenced source locations come from the report; Corruptix does not open those files. Missing fields show `UNKNOWN`, absent stacks are labeled, and long fields are truncated. Details include local paths and addresses as reported, so review them before sharing. Use terminal scrollback to review long stacks and press Enter to return to the menu.

When option 10 asks **Expand all stack frames?**, press Enter for a compact view or answer `y` for the full parsed stacks. Compact mode shows up to three preferred source frames per access, free, or allocation stack. It skips recognized runtime symbols and paths when source frames are available, otherwise falls back to the top frames, and reports omitted frame counts. This is a display heuristic, not a root-cause determination. The direct full view is `uv run corruptix analyze FILE --details --full-stack`. Full output restores runtime frames, other stacks, and original frame excerpts. JSON and Markdown exports retain the full parsed evidence.

## Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- Linux (including WSL2 Ubuntu) or Windows PowerShell

After initial dependency provisioning, analysis is local and does not require internet access or Ollama.

## Install and use on Linux or WSL2

```sh
git clone https://github.com/emiryilmazcsip/corruptix.git
cd corruptix
uv sync
uv run corruptix --help
uv run corruptix --version
uv run corruptix doctor
uv run corruptix analyze examples/diagnostic_reports/sample.log
uv run corruptix analyze examples/diagnostic_reports/sample.log --json
uv run corruptix analyze examples/diagnostic_reports/sample.log --markdown
uv run corruptix analyze examples/diagnostic_reports/sample.log --save
uv run corruptix history --json
uv run corruptix dedup --json
uv run corruptix analyze examples/diagnostic_reports/sample.log --ai --json
uv run corruptix analyze examples/diagnostic_reports/sample.log --ai --review-json
uv run corruptix fuzz --help
uv run corruptix coverage --help
uv run corruptix benchmark benchmarks/datasets/manifest.json --config benchmarks/experiments/deterministic-development.json --json
```

## Install and use in Windows PowerShell

With Git, Python 3.12+, and uv installed:

```powershell
git clone https://github.com/emiryilmazcsip/corruptix.git
Set-Location .\corruptix
uv sync
uv run corruptix doctor
uv run corruptix analyze .\examples\diagnostic_reports\sample.log
uv run corruptix analyze .\examples\diagnostic_reports\sample.log --json
uv run corruptix analyze .\examples\diagnostic_reports\sample.log --markdown
uv run corruptix analyze .\examples\diagnostic_reports\sample.log --save
uv run corruptix history --json
uv run corruptix dedup --json
uv run corruptix analyze .\examples\diagnostic_reports\sample.log --ai --json
uv run corruptix analyze .\examples\diagnostic_reports\sample.log --ai --review-json
uv run corruptix fuzz --help
uv run corruptix coverage --help
uv run corruptix benchmark .\benchmarks\datasets\manifest.json --config .\benchmarks\experiments\deterministic-development.json --json
```

`CORRUPTIX_MAX_ARTIFACT_BYTES` sets the input limit in bytes (default: 1048576; maximum: 104857600). Original files are read only and never modified. The current input must be a regular UTF-8 text file. Symbolic links and Windows junctions in the input path are rejected.

Analysis is deterministic. A recognized ASan category needs at least one stack frame for classification; otherwise the result is `UNKNOWN`. The parser reads the first ASan error in a file and records line-numbered evidence. `--json` includes the artifact, parsed report, finding, evidence, and fingerprint. `--markdown` renders an escaped technical report. Neither mode sends data to a service.

`--save` stores only metadata (artifact ID, hash, filename, classification, and fingerprint) in a local SQLite database. Raw report text and excerpts are not stored. `history` lists saved analyses; `dedup` shows fingerprints observed at least twice. Set `CORRUPTIX_DATA_DIR` to choose the data directory. Deduplication is a heuristic based on category and the first three normalized stack frames; it is not proof that two crashes share a root cause.

AI is disabled unless `--ai` is passed. Install and provision Ollama separately, then select a local model with `--model` (default: `qwen2.5-coder:7b`). `CORRUPTIX_OLLAMA_URL` can point to a loopback HTTP Ollama port (default: `http://127.0.0.1:11434`); nonlocal URLs are rejected. Corruptix sends a bounded, redacted subset of extracted evidence to local Ollama using basic JSON mode with a 120-second inactivity timeout. Redaction is best effort. Since v0.5.0, AI claims use typed facts (`kind`, `value`, optional stack `role`, and one evidence ID); accepted claims must exactly match the cited parsed fact. Corruptix always labels the free-text summary as an unverified hypothesis, regardless of any model-supplied label, and the summary cannot change deterministic findings. Missing Ollama, timeouts, malformed JSON, incorrect citations, or contradictory facts produce an `ai.status` of `fallback` while the deterministic report succeeds. The `doctor` Ollama check detects the executable on PATH, not model or server readiness.

`analyze FILE --ai --review-json` emits a compact JSON packet with each accepted claim beside its cited source line. It also includes the model, prompt version, status, issues, and unverified summary. The packet uses the artifact hash rather than an absolute source path; excerpts receive best-effort redaction. Review the output for private data before sharing it. A fallback has no accepted claims. Evidence IDs change on each run, while the artifact hash and source line identify the cited observation. See the [two-report smoke review](research/real_report_review.md) for observed Qwen output and its limits.

`fuzz TARGET CORPUS --output NEW_DIR` runs one explicitly selected trusted libFuzzer executable on a **copy** of a small seed corpus. It saves bounded output, crash inputs, and any LLVM profile data locally; an ASan crash in the log is passed to the existing triage service. `coverage EXPORT.json --json` reads an existing `llvm-cov export` file and reports source-line and available branch percentages. Both commands have bounded inputs and no cloud dependency. See [local fuzzing and coverage](docs/fuzzing.md) for prerequisites, build commands, limits, and Windows/WSL examples. Research benchmarking on a real labeled dataset remains future work.

`doctor` reports whether `clang++`, `llvm-profdata`, and `llvm-cov` are on PATH, but it does not verify that a native toolchain supports libFuzzer, ASan, and coverage instrumentation together. The executable must be installed separately. The current cloud development environment lacks Clang and LLVM coverage tools, so a real instrumented target has not yet been run here.

`benchmark` reads a versioned manifest of labeled reports and an experiment config. The included configs cover deterministic development, AI-only development, and hybrid held-out runs. AI-only mode withholds the deterministic classification from the prompt; hybrid mode keeps it authoritative. Reports are computed when the command runs. The included synthetic fixtures test the pipeline and are not evidence of model accuracy. See [research methodology](docs/research.md) for metric definitions and limitations.

For AI modes, inspect `ai_fallback_rate`, `failure_reason_counts`, and each run's `ai_issues` before interpreting accuracy. `accepted_only_accuracy` is null when no model response passes validation. The regular `accuracy` includes the fallback policy (`UNKNOWN` in AI-only mode).

Exit codes: `0` success, `2` invalid input or configuration, `3` unsupported format, `4` malformed AddressSanitizer header. `--json` produces a JSON result or error object.

## Development

```sh
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

See [architecture](docs/architecture.md), [roadmap](ROADMAP.md), and [security policy](SECURITY.md). The sample report is synthetic. No benchmark results or model reliability claims are available yet.
