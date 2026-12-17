# Security policy

Corruptix v0.1.0 reads existing diagnostic text only. It does not execute binaries, scan targets, transmit reports, or collect telemetry. Input files are limited in size and must be regular UTF-8 files. Symlinks are refused.

For a security concern, open a private GitHub security advisory for this repository. Avoid posting sensitive diagnostic contents in public issues.

Current limitations: v0.1.0 detects only a simple AddressSanitizer header. The report contents are untrusted and may contain attacker-controlled text. Do not treat format detection as a vulnerability assessment.
