# Corruptix agent guidance

- Work locally and preserve original user diagnostic artifacts.
- Keep CLI commands thin; put reusable workflows in `core`.
- Treat every imported file as untrusted. Enforce bounds before decoding and never execute imported data.
- The opt-in `fuzz` command may execute only a user-selected trusted local target with bounded settings and a copied seed corpus. Never auto-select targets or execute diagnostic artifacts.
- Keep extracted facts separate from future AI claims and retain provenance for every observation.
- Do not claim support, test results, or research metrics without execution evidence.
- Do not add cloud APIs, telemetry, automated scanning, or exploit generation.
- Run `uv run pytest`, `uv run ruff check .`, `uv run ruff format --check .`, and `uv run mypy src` before claiming a milestone complete.
- Do not push, publish, or deploy without the user's explicit approval.
