# Security policy

Corruptix reads existing diagnostic text only. It does not execute binaries, scan targets, transmit reports, or collect telemetry. Input files are limited in size and must be regular UTF-8 files. Symlinks and Windows junctions are refused.

For a security concern, open a private GitHub security advisory for this repository. Avoid posting sensitive diagnostic contents in public issues.

Current limitations: format detection recognizes only a simple AddressSanitizer header. The report contents are untrusted and may contain attacker-controlled text. Do not treat format detection as a vulnerability assessment. On Windows, path components are checked for links before opening; a concurrent adversarial rename of a parent directory can race this check. Analyze files from a trusted directory when such an adversary is present.
