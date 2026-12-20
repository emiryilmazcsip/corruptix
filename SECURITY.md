# Security policy

Corruptix's analysis, coverage, and benchmark commands read local files without executing them. The opt-in `fuzz` command executes one explicitly selected trusted local binary on a copied seed corpus. It does not choose targets or scan systems. Fuzz targets have the current user's operating-system permissions; the libFuzzer RSS setting is not a hard sandbox. Corruptix does not transmit reports to cloud services or collect telemetry. Diagnostic and coverage inputs are size-limited; symlinks and Windows junctions are refused. Optional AI requests use only loopback HTTP, carry a bounded and best-effort-redacted subset of evidence, and give the model no shell or filesystem tools.

For a security concern, open a private GitHub security advisory for this repository. Avoid posting sensitive diagnostic contents in public issues.

Current limitations: parsing covers a subset of AddressSanitizer text syntax and reads the first report in a file. The report contents are untrusted and may contain attacker-controlled text. Classification and duplicate grouping do not establish exploitability, severity, or common root cause. AI validation checks schema, references, and selected contradictions; it does not prove the truth of free-text claims. Review AI text as unverified. On Windows, path components are checked for links before opening; a concurrent adversarial rename of a parent directory can race this check. Analyze files from a trusted directory when such an adversary is present.

Benchmark manifests and experiment configs are size-limited local inputs. Dataset paths cannot leave the manifest directory; report hashes must match before metrics are produced. The included held-out fixtures are public educational data, not a blinded security evaluation.

Fuzz run output directories must be new and outside the seed corpus. The original seeds are not modified. The captured output is capped at 1 MiB and may be truncated; a truncated log may not contain a complete ASan report. The runner does not provide a container or operating-system sandbox for the selected target. Only use it with binaries you trust and are authorized to run.
