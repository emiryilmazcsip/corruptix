# v0.8.2 architecture

The CLI calls reusable application services. It does not read diagnostic files directly. Future API and dashboard interfaces should use the same services.

The interactive numbered menu is a CLI presentation component. On a TTY, startup without a command opens the red welcome screen; redirected input/output receives ordinary help. Menu actions dispatch argument lists through the same Typer commands without a shell, preserving the existing validation and application services. Local fuzzing requires explicit confirmation in the menu.

The terminal details renderer consumes the same `AnalysisResult` as the JSON and Markdown renderers. `analyze --details` and menu option 10 show parsed access facts, non-frame evidence, and frames grouped by role, each with its report line and evidence ID. Imported values use literal Rich text with control characters removed. The view limits observations to 32, uses the parser's 64-frame cap, and truncates long fields to 500 characters. Source locations are displayed from diagnostic evidence, with no source-file access.

Compact mode chooses up to three source frames per main stack, excluding recognized runtime prefixes and system paths when possible. When that heuristic finds none, the view retains the top three parsed frames. Omitted counts are explicit. `--full-stack` with `--details` restores all parsed roles, runtime frames, and original excerpts. Menu option 10 asks which view to display. The heuristic never changes stored evidence, classification, or exports.

```mermaid
flowchart LR
    CLI[Typer CLI] --> Core[Core analysis service]
    Core --> Ingestion[Bounded text ingestion]
    Core --> Detection[Format detection]
    Core --> Parser[ASan parser]
    Core --> Classifier[Deterministic classification]
    CLI --> Reporting[JSON and Markdown reporting]
    CLI --> Review[Source-linked AI review packet]
    CLI --> Fuzz[Opt-in local libFuzzer runner]
    Fuzz --> Copy[Copied seed corpus]
    Fuzz --> Core
    CLI --> Coverage[LLVM export JSON analysis]
    CLI --> AI[Optional local AI validation]
    CLI --> Storage[Optional SQLite metadata history]
    Storage --> Dedup[Fingerprint grouping]
    CLI --> Benchmark[Research benchmark service]
    Benchmark --> Manifest[Hashed dataset manifest]
    Benchmark --> Core
    Core --> Models[Pydantic models]
    Ingestion --> Files[Existing local report]
```

```mermaid
classDiagram
    class Artifact {
      schema_version: 0.1
      id: UUID
      source_path: str
      filename: str
      sha256: str
      size_bytes: int
      format: addresssanitizer
    }
    class EvidenceItem {
      schema_version: 0.1
      id: UUID
      artifact_id: UUID
      start_line: int
      end_line: int
      observation: str
      excerpt: str
    }
    class StackFrame {
      schema_version: 0.5
      role: access|free|allocation|other
      evidence_id: UUID
      function: str?
      location: str?
    }
    class AIClaim {
      schema_version: 0.5
      kind: typed fact
      value: str|int
      role: stack role?
      evidence_ids: one UUID
    }
    Artifact "1" --> "0..*" EvidenceItem : source
    AnalysisResult --> Artifact
    AnalysisResult --> DiagnosticReport
    AnalysisResult --> Finding
    DiagnosticReport --> EvidenceItem
    DiagnosticReport --> StackFrame
    AIClaim --> EvidenceItem : cites
    CrashCluster --> AnalysisResult : fingerprint
```

```mermaid
flowchart TD
    File[Input path] --> Path[Reject symlinks and nonregular files]
    Path --> Size[Enforce byte limit]
    Size --> Decode[Decode UTF-8]
    Decode --> Detect[Detect ASan header]
    Detect --> Hash[Compute SHA-256]
    Hash --> Parse[Parse category, access and frames]
    Parse --> Evidence[Assign source-line evidence IDs]
    Evidence --> Classify[Classify or UNKNOWN]
    Classify --> Output[Analysis result]
```

The parser reads the first ASan error in a file, records exact source lines for extracted observations (including allocation and free stack headings), labels frame roles, and caps stack extraction at 64 frames. Recognized categories require a stack frame for classification. The fingerprint uses category and up to three normalized frames, falling back to the file hash without frames. Grouping is heuristic. SQLite stores only metadata when `--save` is used; raw diagnostic text is not persisted. Schema migrations are not implemented yet.

## Opt-in fuzzing and coverage

```mermaid
flowchart LR
    Target[Explicit trusted libFuzzer target] --> Runner[Bounded local runner]
    Seeds[Existing seed files] --> Copy[New working corpus]
    Copy --> Runner
    Runner --> Log[Bounded local fuzz log]
    Runner --> Crashes[Local crash inputs]
    Log --> Core[Existing ASan analysis service]
    Runner --> Profiles[Optional LLVM raw profiles]
    Profiles --> LLVM[External llvm-profdata and llvm-cov]
    LLVM --> JSON[Existing coverage export JSON]
    JSON --> Coverage[Read-only coverage analysis]
```

The runner uses a subprocess argument list without a shell, executes only a target named by the user, and never runs crash inputs. It caps the duration, copies the flat seed corpus, and creates a new output directory. This is not a container or a hard operating-system memory sandbox. The coverage importer validates a bounded LLVM export and computes line and branch percentages; it does not run `llvm-cov` itself. See [fuzzing and coverage](fuzzing.md).

## Optional AI verification boundary

```mermaid
flowchart LR
    Evidence[Verified extracted evidence and stack roles] --> Prompt[Bounded redacted prompt]
    Evidence --> Candidates[Typed candidate facts for hybrid mode]
    Candidates --> Prompt
    Prompt --> Local[Optional local model]
    Local --> Schema[Pydantic schema validation]
    Schema --> References[Exact value, role, and citation checks]
    References --> Report[Checked typed facts and unverified summary]
    References --> Fallback[Deterministic fallback on failure]
```

`--ai` enables this flow. The provider interface currently has a local Ollama implementation using loopback HTTP, bounded responses, and a 120-second inactivity timeout. Ollama receives a basic JSON-mode request; the full Pydantic schema and evidence checks run after generation. The prompt contains at most 14 shortened evidence excerpts, including available allocation and free stack context, and applies best-effort redaction for common private values. Hybrid mode also includes at most nine candidate facts copied from parsed evidence; AI-only mode receives no deterministic classification or candidate facts. The response is limited to three typed claims and 768 generated tokens. Model output is schema checked. Every accepted typed claim must match the exact cited observation, including a frame's role. Missing-site labels must agree with recorded sections, and the structured classification must match the deterministic result in hybrid mode. Corruptix sets the summary's hypothesis label itself; its truth is not proven by these checks. The deterministic result remains authoritative and unchanged on all AI failures.

## Next phase

Expand ASan syntax coverage, obtain independently labeled reports and human claim-support annotations, add schema migrations, and run a held-out model evaluation. The public synthetic held-out fixtures currently exercise workflow separation only.
