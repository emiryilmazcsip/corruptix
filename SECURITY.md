# Security policy

Corruptix reads existing diagnostic text only. It does not execute binaries, scan targets, transmit reports to cloud services, or collect telemetry. Input files are limited in size and must be regular UTF-8 files. Symlinks and Windows junctions are refused. Optional AI requests use only loopback HTTP, carry a bounded and best-effort-redacted subset of evidence, and give the model no shell or filesystem tools.

For a security concern, open a private GitHub security advisory for this repository. Avoid posting sensitive diagnostic contents in public issues.

Current limitations: parsing covers a subset of AddressSanitizer text syntax and reads the first report in a file. The report contents are untrusted and may contain attacker-controlled text. Classification and duplicate grouping do not establish exploitability, severity, or common root cause. AI validation checks schema, references, and selected contradictions; it does not prove the truth of free-text claims. Review AI text as unverified. On Windows, path components are checked for links before opening; a concurrent adversarial rename of a parent directory can race this check. Analyze files from a trusted directory when such an adversary is present.

Benchmark manifests and experiment configs are size-limited local inputs. Dataset paths cannot leave the manifest directory; report hashes must match before metrics are produced. The included held-out fixtures are public educational data, not a blinded security evaluation.
