# v0.4.3 architecture

The CLI calls reusable application services. It does not read diagnostic files directly. Future API and dashboard interfaces should use the same services.

```mermaid
flowchart LR
    CLI[Typer CLI] --> Core[Core analysis service]
    Core --> Ingestion[Bounded text ingestion]
    Core --> Detection[Format detection]
    Core --> Parser[ASan parser]
    Core --> Classifier[Deterministic classification]
    CLI --> Reporting[JSON and Markdown reporting]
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
    Artifact "1" --> "0..*" EvidenceItem : source
    AnalysisResult --> Artifact
    AnalysisResult --> DiagnosticReport
    AnalysisResult --> Finding
    DiagnosticReport --> EvidenceItem
    DiagnosticReport --> StackFrame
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

The parser reads the first ASan error in a file, records exact source lines for extracted observations (including allocation and free stack headings), and caps stack extraction at 64 frames. Recognized categories require a stack frame for classification. The fingerprint uses category and up to three normalized frames, falling back to the file hash without frames. Grouping is heuristic. SQLite stores only metadata when `--save` is used; raw diagnostic text is not persisted. Schema migrations are not implemented yet.

## Optional AI verification boundary

```mermaid
flowchart LR
    Evidence[Verified extracted evidence] --> Prompt[Bounded redacted prompt]
    Prompt --> Local[Optional local model]
    Local --> Schema[JSON Schema and Pydantic validation]
    Schema --> References[Evidence and contradiction checks]
    References --> Report[Claims labeled unverified]
    References --> Fallback[Deterministic fallback on failure]
```

`--ai` enables this flow. The provider interface currently has a local Ollama implementation using loopback HTTP, bounded requests, and a 30-second timeout. The prompt contains at most 20 shortened evidence excerpts, including available allocation and free stack context, and applies best-effort redaction for common private values. Model output is schema checked, at least one claim must cite extracted evidence, missing-site labels must agree with recorded sections, and the structured classification must match the deterministic result. Validation does not prove free-text truth. The deterministic result remains authoritative and unchanged on all AI failures.

## Next phase

Expand ASan syntax coverage, obtain independently labeled reports and human claim-support annotations, add schema migrations, and run a held-out model evaluation. The public synthetic held-out fixtures currently exercise workflow separation only.
