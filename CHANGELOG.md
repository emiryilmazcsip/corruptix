# Changelog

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
