# v0.1.0 architecture

The CLI calls reusable application services. It does not read diagnostic files directly. Future API and dashboard interfaces should use the same services.

```mermaid
flowchart LR
    CLI[Typer CLI] --> Core[Core analysis service]
    Core --> Ingestion[Bounded text ingestion]
    Core --> Detection[Format detection]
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
```

```mermaid
flowchart TD
    File[Input path] --> Path[Reject symlinks and nonregular files]
    Path --> Size[Enforce byte limit]
    Size --> Decode[Decode UTF-8]
    Decode --> Detect[Detect ASan header]
    Detect --> Hash[Compute SHA-256]
    Hash --> Output[Artifact metadata]
```

No evidence observations are extracted in v0.1.0; `EvidenceItem` defines the provenance contract for the next phase. Format detection is deliberately narrow and is not a full parser. A header alone does not establish root cause, security impact, or exploitability.

## Planned AI verification boundary

```mermaid
flowchart LR
    Evidence[Verified extracted evidence] --> Prompt[Redacted structured prompt]
    Prompt --> Local[Optional local model]
    Local --> Schema[JSON Schema and Pydantic validation]
    Schema --> References[Evidence and contradiction checks]
    References --> Report[Claims labeled as supported or hypothesis]
```

This AI flow is a future design, not implemented behavior. It will never override extracted facts.

## Next phase

Build a source-line-preserving ASan parser, classification with `UNKNOWN`, versioned result models, and JSON/Markdown reporting. Add tests against educational synthetic reports before introducing optional local AI.
