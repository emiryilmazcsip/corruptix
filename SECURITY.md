# Security policy

Corruptix reads existing diagnostic text only. It does not execute binaries, scan targets, transmit reports, or collect telemetry. Input files are limited in size and must be regular UTF-8 files. Symlinks and Windows junctions are refused.

For a security concern, open a private GitHub security advisory for this repository. Avoid posting sensitive diagnostic contents in public issues.

Current limitations: parsing covers a subset of AddressSanitizer text syntax and reads the first report in a file. The report contents are untrusted and may contain attacker-controlled text. Classification and duplicate grouping do not establish exploitability, severity, or common root cause. On Windows, path components are checked for links before opening; a concurrent adversarial rename of a parent directory can race this check. Analyze files from a trusted directory when such an adversary is present.
