"""Literal, bounded rendering of diagnostic evidence in a local terminal."""

import re

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from corruptix.models.diagnostic import AnalysisResult, StackFrame


def _source_frames(frames: list[StackFrame]) -> list[StackFrame]:
    """Prefer symbolized source frames using a display heuristic, not attribution."""
    selected = []
    for frame in frames:
        function = frame.function or ""
        location = (frame.location or "").replace("\\", "/")
        if (
            not re.search(r":\d+(?::\d+)?(?:\s|$)", location)
            or location.startswith(("/usr/", "/lib/", "/lib64/"))
            or function.startswith(
                (
                    "fuzzer::",
                    "std::",
                    "__asan",
                    "__sanitizer",
                    "operator new",
                    "operator delete",
                )
            )
        ):
            continue
        selected.append(frame)
    return selected


def diagnostic_text(value: str, *, limit: int = 500) -> Text:
    """Display imported text literally, with terminal control characters removed."""
    clean = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", value)
    return Text(
        clean[:limit] + (" … [truncated]" if len(clean) > limit else ""),
        overflow="fold",
    )


def print_diagnostic_details(
    console: Console, result: AnalysisResult, *, full_stack: bool = False
) -> None:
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
    if not full_stack:
        console.print(
            "Compact stacks: prefer source frames outside recognized runtime paths "
            "and symbols; otherwise show top frames. This is a display heuristic."
        )
    for role, title in (
        ("access", "Access stack"),
        ("free", "Free stack"),
        ("allocation", "Allocation stack"),
        ("other", "Other stack frames"),
    ):
        frames = [frame for frame in report.stack_frames if frame.role == role]
        if role == "other" and (not frames or not full_stack):
            if frames and not full_stack:
                console.print(
                    f"{len(frames)} other stack frames hidden in compact view."
                )
            continue
        console.print(Text(title, style="bold red"))
        if not frames:
            console.print("No frames present in the parsed report.")
            continue
        visible = frames if full_stack else (_source_frames(frames) or frames)[:3]
        for frame in visible:
            body = Text()
            body.append(
                f"Report line {frame.line_number} | evidence {frame.evidence_id}\n",
                style="dim",
            )
            body.append("Function: ", style="bold")
            body.append_text(diagnostic_text(frame.function or "UNKNOWN"))
            body.append("\nSource location: ", style="bold")
            body.append_text(diagnostic_text(frame.location or "UNKNOWN"))
            if full_stack:
                body.append("\nReported line: ", style="bold")
                body.append_text(diagnostic_text(by_id[frame.evidence_id].excerpt))
            console.print(Panel(body, title=f"#{frame.index}", border_style="red"))
        if len(visible) < len(frames):
            console.print(
                f"Showing {len(visible)} of {len(frames)} frames in this stack."
            )
    if not full_stack:
        console.print(
            "Use --details --full-stack, or choose full stacks in menu "
            "option 10, to expand."
        )
    console.print(
        "Details show the first parsed ASan report and at most 64 stack frames. "
        "Long fields are truncated for display."
    )
