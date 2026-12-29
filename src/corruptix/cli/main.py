"""Corruptix command-line interface."""

import json
import os
import platform
import shutil
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from corruptix import __version__
from corruptix.ai.interpret import interpret
from corruptix.ai.models import ValidationResult
from corruptix.ai.provider import OllamaProvider
from corruptix.cli.menu import interactive_terminal, run_menu
from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.core.exceptions import CorruptixError
from corruptix.core.logging import configure_logging
from corruptix.coverage.llvm import analyze_llvm_coverage
from corruptix.fuzzing.libfuzzer import FuzzSettings, run_libfuzzer
from corruptix.reporting.markdown import render_markdown
from corruptix.reporting.review import build_review_packet
from corruptix.reporting.terminal import diagnostic_text, print_diagnostic_details
from corruptix.research.benchmark import run_benchmark
from corruptix.storage.history import list_clusters, list_history, save_result

app = typer.Typer(
    help="From crash to cause. Fuzz trusted local targets and triage diagnostics.",
    no_args_is_help=False,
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
    ctx: typer.Context,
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
    if ctx.invoked_subcommand is None:
        if interactive_terminal():
            menu()
        else:
            typer.echo(ctx.get_help())


@app.command()
def menu() -> None:
    """Open the interactive red terminal menu."""
    if not interactive_terminal():
        error_console.print(
            "Menu requires an interactive terminal. Use --help for commands."
        )
        raise typer.Exit(2)

    def execute(args: list[str]) -> None:
        try:
            app(args=args, standalone_mode=False)
        except typer.Exit:
            pass

    run_menu(console, execute)


@app.command()
def doctor(
    json_output: Annotated[
        bool, typer.Option("--json", help="Emit machine-readable JSON")
    ] = False,
) -> None:
    """Show local runtime readiness; Ollama and LLVM tools are optional."""
    try:
        config = AppConfig.from_env()
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    data = {
        "corruptix_version": __version__,
        "python_version": platform.python_version(),
        "max_artifact_bytes": config.max_artifact_bytes,
        "ollama_available": shutil.which("ollama") is not None,
        "clang_available": shutil.which("clang++") is not None,
        "llvm_profdata_available": shutil.which("llvm-profdata") is not None,
        "llvm_cov_available": shutil.which("llvm-cov") is not None,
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
    review_json: Annotated[
        bool, typer.Option("--review-json", help="Emit AI claims with cited lines")
    ] = False,
    details: Annotated[
        bool,
        typer.Option("--details", help="Show access, stacks, and cited report lines"),
    ] = False,
    full_stack: Annotated[
        bool,
        typer.Option("--full-stack", help="Expand all parsed frames with --details"),
    ] = False,
    save: Annotated[
        bool, typer.Option("--save", help="Save metadata in local history")
    ] = False,
    ai: Annotated[
        bool, typer.Option("--ai", help="Request optional local Ollama interpretation")
    ] = False,
    model: Annotated[
        str, typer.Option("--model", help="Local Ollama model identifier")
    ] = "qwen2.5-coder:7b",
) -> None:
    """Parse and classify an existing AddressSanitizer report."""
    if sum((json_output, markdown, review_json, details)) > 1:
        _fail(CorruptixError("Choose one output format"), json_output=True)
    if full_stack and not details:
        _fail(CorruptixError("--full-stack requires --details"), json_output=True)
    if review_json and not ai:
        _fail(CorruptixError("--review-json requires --ai"), json_output=True)
    try:
        config = AppConfig.from_env()
        result = analyze_report(path, config)
        if save:
            save_result(result, config.data_dir)
    except CorruptixError as error:
        _fail(error, json_output=json_output or review_json)
    ai_result: ValidationResult | None = None
    if ai:
        if not 1 <= len(model) <= 100:
            _fail(
                CorruptixError("Model identifier must be 1–100 characters"),
                json_output=json_output or review_json,
            )
        try:
            provider = OllamaProvider(
                os.getenv("CORRUPTIX_OLLAMA_URL", "http://127.0.0.1:11434")
            )
            ai_result = interpret(result, provider, model=model)
        except ValueError:
            ai_result = ValidationResult(
                status="fallback", model=model, issues=["Invalid local Ollama URL"]
            )
    if review_json:
        assert ai_result is not None
        typer.echo(json.dumps(build_review_packet(result, ai_result), sort_keys=True))
        return
    data = result.artifact.model_dump(mode="json")
    data.update(
        {
            "report": result.report.model_dump(mode="json"),
            "finding": result.finding.model_dump(mode="json"),
            "fingerprint": result.fingerprint,
        }
    )
    if ai_result is not None:
        data["ai"] = ai_result.model_dump(mode="json")
    if json_output:
        typer.echo(json.dumps(data, sort_keys=True))
        return
    if markdown:
        typer.echo(render_markdown(result, ai_result))
        return
    table = Table(title="Artifact analysis")
    table.add_column("Field")
    table.add_column("Value")
    for key in ("id", "filename", "size_bytes", "sha256", "format"):
        table.add_row(key.replace("_", " "), diagnostic_text(str(data[key])))
    table.add_row("classification", result.finding.classification)
    table.add_row("stack frames", str(len(result.report.stack_frames)))
    if ai_result is not None:
        table.add_row("AI status", ai_result.status)
        if ai_result.response is not None:
            table.add_row(
                "AI hypothesis (unverified)",
                diagnostic_text(ai_result.response.summary),
            )
        elif ai_result.issues:
            table.add_row("AI note", "; ".join(ai_result.issues))
    console.print(table)
    if details:
        print_diagnostic_details(console, result, full_stack=full_stack)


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


@app.command()
def coverage(
    path: Annotated[Path, typer.Argument(help="Existing llvm-cov export JSON")],
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Summarize source coverage from an existing local LLVM export."""
    try:
        result = analyze_llvm_coverage(path)
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    if json_output:
        typer.echo(result.model_dump_json())
        return
    table = Table(title="LLVM source coverage")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("lines", f"{result.lines_covered}/{result.lines_total}")
    table.add_row("line coverage", str(result.line_percent))
    if result.branches_total is not None:
        table.add_row("branches", f"{result.branches_covered}/{result.branches_total}")
        table.add_row("branch coverage", str(result.branch_percent))
    table.add_row("source files", str(len(result.files)))
    console.print(table)
    if result.files:
        files = Table(title="Lowest line coverage")
        files.add_column("File")
        files.add_column("Covered lines")
        files.add_column("Percent")
        for item in result.files[:10]:
            files.add_row(
                escape(item.name),
                f"{item.lines_covered}/{item.lines_total}",
                "n/a" if item.line_percent is None else str(item.line_percent),
            )
        console.print(files)


@app.command()
def fuzz(
    target: Annotated[Path, typer.Argument(help="Trusted local libFuzzer executable")],
    corpus: Annotated[Path, typer.Argument(help="Existing flat seed corpus")],
    output: Annotated[Path, typer.Option("--output", help="New run directory")],
    seconds: Annotated[int, typer.Option("--seconds", help="Run duration limit")] = 30,
    input_timeout: Annotated[
        int, typer.Option("--input-timeout", help="Seconds per input")
    ] = 5,
    rss_limit_mb: Annotated[
        int, typer.Option("--rss-limit-mb", help="libFuzzer RSS limit")
    ] = 1024,
    max_len: Annotated[
        int, typer.Option("--max-len", help="Maximum input bytes")
    ] = 4096,
    target_arg: Annotated[
        list[str] | None, typer.Option("--target-arg", help="Target argument")
    ] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Run one explicitly selected trusted target on a copied seed corpus."""
    try:
        result = run_libfuzzer(
            target,
            corpus,
            output,
            settings=FuzzSettings(
                seconds=seconds,
                input_timeout=input_timeout,
                rss_limit_mb=rss_limit_mb,
                max_len=max_len,
            ),
            target_args=tuple(target_arg or ()),
        )
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    if json_output:
        typer.echo(result.model_dump_json())
        return
    table = Table(title="Local libFuzzer run")
    table.add_column("Field")
    table.add_column("Value")
    for label, value in (
        ("status", result.status),
        ("exit code", result.exit_code),
        ("seed count", result.seed_count),
        ("crash artifacts", len(result.crash_artifacts)),
        ("classification", result.classification or "UNKNOWN"),
        ("log", result.log_path),
    ):
        table.add_row(label, escape(str(value)))
    console.print(table)


@app.command()
def benchmark(
    manifest: Annotated[Path, typer.Argument(help="Labeled dataset manifest JSON")],
    config: Annotated[Path, typer.Option("--config", help="Experiment config JSON")],
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Measure one local diagnostic experiment from a fixed manifest."""
    try:
        result = run_benchmark(manifest, config)
    except CorruptixError as error:
        _fail(error, json_output=json_output)
    if json_output:
        typer.echo(result.model_dump_json())
        return
    table = Table(title="Benchmark result")
    table.add_column("Metric")
    table.add_column("Value")
    for key in (
        "dataset_id",
        "accuracy",
        "accepted_only_accuracy",
        "ai_fallback_rate",
        "macro_precision",
        "macro_recall",
        "macro_f1",
        "abstention_rate",
        "evidence_reference_validity",
        "unsupported_claim_rate",
        "mean_latency_ms",
        "dedup_pair_accuracy",
        "repeated_run_consistency",
    ):
        table.add_row(key.replace("_", " "), str(getattr(result, key)))
    console.print(table)
