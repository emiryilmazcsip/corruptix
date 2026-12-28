"""Literal, bounded rendering of diagnostic evidence in a local terminal."""

import re

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from corruptix.models.diagnostic import AnalysisResult


def diagnostic_text(value: str, *, limit: int = 500) -> Text:
    """Display imported text literally, with terminal control characters removed."""
    clean = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", value)
    return Text(
        clean[:limit] + (" … [truncated]" if len(clean) > limit else ""),
        overflow="fold",
    )


def print_diagnostic_details(console: Console, result: AnalysisResult) -> None:
    """Show parsed facts with provenance; do not read referenced source files."""
    report = result.report
    facts = Table(title="Faulting access", border_style="red")
    facts.add_column("Field", style="bold")
    facts.add_column("Extracted observation")
    facts.add_row("Reported category", diagnostic_text(report.raw_category))
    facts.add_row("Access kind", report.access_kind or "UNKNOWN")
    facts.add_row(
        "Access size",
        (
            f"{report.access_size} {'byte' if report.access_size == 1 else 'bytes'}"
            if report.access_size is not None
            else "UNKNOWN"
        ),
    )
    facts.add_row("Classification reason", diagnostic_text(result.finding.reason))
    console.print(facts)
    console.print(
        "Report lines refer to the input log; source locations are reported by ASan. "
        "A stack frame does not establish root cause."
    )
    console.print("[bold red]Diagnostic evidence[/]")
    observations = [
        item for item in report.evidence if item.observation != "Stack frame"
    ]
    for item in observations[:32]:
        body = Text()
        body.append(
            f"Report line {item.start_line} | evidence {item.id}\n", style="dim"
        )
        body.append_text(diagnostic_text(item.excerpt))
        console.print(
            Panel(body, title=diagnostic_text(item.observation), border_style="red")
        )
    if len(observations) > 32:
        console.print("Additional diagnostic observations omitted from this view.")
    by_id = {item.id: item for item in report.evidence}
    for role, title in (
        ("access", "Access stack"),
        ("free", "Free stack"),
        ("allocation", "Allocation stack"),
        ("other", "Other stack frames"),
    ):
        frames = [frame for frame in report.stack_frames if frame.role == role]
        if role == "other" and not frames:
            continue
        console.print(Text(title, style="bold red"))
        if not frames:
            console.print("No frames present in the parsed report.")
            continue
        for frame in frames:
            body = Text()
            body.append(
                f"Report line {frame.line_number} | evidence {frame.evidence_id}\n",
                style="dim",
            )
            body.append("Function: ", style="bold")
            body.append_text(diagnostic_text(frame.function or "UNKNOWN"))
            body.append("\nSource location: ", style="bold")
            body.append_text(diagnostic_text(frame.location or "UNKNOWN"))
            body.append("\nReported line: ", style="bold")
            body.append_text(diagnostic_text(by_id[frame.evidence_id].excerpt))
            console.print(Panel(body, title=f"#{frame.index}", border_style="red"))
    console.print(
        "Details show the first parsed ASan report and at most 64 stack frames. "
        "Long fields are truncated for display."
    )
