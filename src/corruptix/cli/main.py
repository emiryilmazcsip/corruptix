"""Corruptix command-line interface."""

import json
import platform
import shutil
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from corruptix import __version__
from corruptix.core.analysis import analyze_artifact
from corruptix.core.config import AppConfig
from corruptix.core.exceptions import CorruptixError
from corruptix.core.logging import configure_logging

app = typer.Typer(
    help="From crash to cause. Analyze existing memory diagnostic reports locally.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
error_console = Console(stderr=True)


def _fail(error: CorruptixError, *, json_output: bool) -> None:
    if json_output:
        typer.echo(json.dumps({"error": str(error), "exit_code": error.exit_code}))
    else:
        error_console.print(f"[red]Error:[/red] {error}")
    raise typer.Exit(error.exit_code)


@app.callback(invoke_without_command=True)
def main(
    version: Annotated[
        bool, typer.Option("--version", help="Show version and exit", is_eager=True)
    ] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", help="Enable JSON logs")
    ] = False,
) -> None:
    """Initialize CLI behavior shared by commands."""
    if version:
        typer.echo(f"corruptix {__version__}")
        raise typer.Exit()
    configure_logging(verbose=verbose)


@app.command()
def doctor(
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON")
    ] = False,
) -> None:
    """Show local runtime readiness; Ollama is optional."""
    try:
        config = AppConfig.from_env()
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    data = {
        "corruptix_version": __version__,
        "python_version": platform.python_version(),
        "max_artifact_bytes": config.max_artifact_bytes,
        "ollama_available": shutil.which("ollama") is not None,
        "status": "ready",
    }
    if json_output:
        typer.echo(json.dumps(data, sort_keys=True))
        return
    table = Table(title="Corruptix doctor")
    table.add_column("Check")
    table.add_column("Result")
    for key, value in data.items():
        table.add_row(key.replace("_", " "), str(value))
    console.print(table)
    if not data["ollama_available"]:
        console.print("Ollama is unavailable; deterministic analysis remains ready.")


@app.command()
def analyze(
    path: Annotated[Path, typer.Argument(help="Existing diagnostic text file")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON")
    ] = False,
) -> None:
    """Report content identity and detected diagnostic format."""
    try:
        artifact = analyze_artifact(path, AppConfig.from_env())
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    data = artifact.model_dump(mode="json")
    if json_output:
        typer.echo(json.dumps(data, sort_keys=True))
        return
    table = Table(title="Artifact analysis")
    table.add_column("Field")
    table.add_column("Value")
    for key in ("id", "filename", "size_bytes", "sha256", "format"):
        table.add_row(key.replace("_", " "), str(data[key]))
    console.print(table)
