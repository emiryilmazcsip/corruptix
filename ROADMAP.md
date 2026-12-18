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

## Later research milestones

- Establish labeled development and held-out datasets with reproducible experiment manifests and measured metrics.
- Add UBSan and GDB transcript parsers, then shared-service local API and dashboard.
- Add database migrations before evolving the SQLite schema.

Features and research metrics will be documented only after implementation and measurement.
