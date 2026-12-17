# Corruptix

**From crash to cause.**

Corruptix is an open-source, local-first framework for analyzing existing memory diagnostic reports. v0.1.1 identifies bounded diagnostic text artifacts and recognizes a basic AddressSanitizer report. It does not yet parse findings, classify memory errors, deduplicate reports, or run AI inference.

Author: Emir T. Yilmaz.

## Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/)
- Linux (including WSL2 Ubuntu) or Windows PowerShell

After initial dependency provisioning, analysis is local and does not require internet access or Ollama.

## Install and use on Linux or WSL2

```sh
git clone https://github.com/emiryilmazcsip/corruptix.git
cd corruptix
uv sync
uv run corruptix --help
uv run corruptix --version
uv run corruptix doctor
uv run corruptix analyze examples/diagnostic_reports/sample.log
uv run corruptix analyze examples/diagnostic_reports/sample.log --json
```

## Install and use in Windows PowerShell

With Git, Python 3.12+, and uv installed:

```powershell
git clone https://github.com/emiryilmazcsip/corruptix.git
Set-Location .\corruptix
uv sync
uv run corruptix doctor
uv run corruptix analyze .\examples\diagnostic_reports\sample.log
uv run corruptix analyze .\examples\diagnostic_reports\sample.log --json
```

`CORRUPTIX_MAX_ARTIFACT_BYTES` sets the input limit in bytes (default: 1048576; maximum: 104857600). Original files are read only and never modified. The current input must be a regular UTF-8 text file. Symbolic links and Windows junctions in the input path are rejected.

Exit codes: `0` success, `2` invalid input or configuration, `3` unsupported format, `4` malformed AddressSanitizer header. `--json` produces a JSON result or error object.

## Development

```sh
uv run pytest
uv run ruff check .
uv run ruff format --check .
uv run mypy src
```

See [architecture](docs/architecture.md), [roadmap](ROADMAP.md), and [security policy](SECURITY.md). The sample report is synthetic. No benchmark results or model reliability claims are available yet.
