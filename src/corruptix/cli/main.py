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
from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.core.exceptions import CorruptixError
from corruptix.core.logging import configure_logging
from corruptix.reporting.markdown import render_markdown
from corruptix.storage.history import list_clusters, list_history, save_result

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
    markdown: Annotated[
        bool, typer.Option("--markdown", help="Emit Markdown report")
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Save metadata in local history")
    ] = False,
) -> None:
    """Parse and classify an existing AddressSanitizer report."""
    if json_output and markdown:
        _fail(CorruptixError("Choose either --json or --markdown"), json_output=True)
    try:
        config = AppConfig.from_env()
        result = analyze_report(path, config)
        if save:
            save_result(result, config.data_dir)
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    data = result.artifact.model_dump(mode="json")
    data.update(
        {
            "report": result.report.model_dump(mode="json"),
            "finding": result.finding.model_dump(mode="json"),
            "fingerprint": result.fingerprint,
        }
    )
    if json_output:
        typer.echo(json.dumps(data, sort_keys=True))
        return
    if markdown:
        typer.echo(render_markdown(result))
        return
    table = Table(title="Artifact analysis")
    table.add_column("Field")
    table.add_column("Value")
    for key in ("id", "filename", "size_bytes", "sha256", "format"):
        table.add_row(key.replace("_", " "), str(data[key]))
    table.add_row("classification", result.finding.classification)
    table.add_row("stack frames", str(len(result.report.stack_frames)))
    console.print(table)


@app.command()
def history(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List locally saved analysis metadata."""
    try:
        rows = list_history(AppConfig.from_env().data_dir)
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    if json_output:
        typer.echo(json.dumps(rows, default=str))
    else:
        table = Table(title="Analysis history")
        for column in ("id", "filename", "classification", "created_at"):
            table.add_column(column)
        for row in rows:
            table.add_row(
                *(
                    str(row[column])
                    for column in ("id", "filename", "classification", "created_at")
                )
            )
        console.print(table)


@app.command()
def dedup(
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Show repeated local reports grouped by deterministic fingerprint."""
    try:
        clusters = list_clusters(AppConfig.from_env().data_dir)
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    if json_output:
        typer.echo(json.dumps([item.model_dump(mode="json") for item in clusters]))
    else:
        table = Table(title="Duplicate clusters")
        for column in ("fingerprint", "classification", "count"):
            table.add_column(column)
        for item in clusters:
            table.add_row(item.fingerprint, item.classification, str(item.count))
        console.print(table)
