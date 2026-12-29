"""Interactive terminal navigation using the existing command workflows."""

import sys
from collections.abc import Callable

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text

from corruptix import __version__

BANNER = r"""  ____ ___  ____  ____  _   _ ____ _____ _____  __
 / ___/ _ \|  _ \|  _ \| | | |  _ \_   _|_ _\ \/ /
| |  | | | | |_) | |_) | | | | |_) || |  | | \  /
| |__| |_| |  _ <|  _ <| |_| |  __/ | |  | | /  \
 \____\___/|_| \_\_| \_\\___/|_|    |_| |___/_/\_\
"""

OPTIONS = (
    ("1", "Analyze a crash report", "Deterministic ASan classification"),
    ("2", "Analyze with local AI", "Optional Ollama explanation and evidence checks"),
    ("3", "Run local fuzzing", "Select a trusted libFuzzer target and seed corpus"),
    ("4", "View source coverage", "Read an existing LLVM coverage JSON export"),
    ("5", "Check setup", "Python, Ollama, and LLVM tool availability"),
    ("6", "Analysis history", "View saved local metadata"),
    ("7", "Duplicate groups", "Group repeated saved reports"),
    ("8", "Run a benchmark", "Choose a dataset manifest and experiment config"),
    ("9", "Command help", "Show all scriptable CLI commands"),
    ("10", "Inspect crash evidence", "Access details, stacks, and cited report lines"),
    ("0", "Exit", ""),
)


def interactive_terminal() -> bool:
    """Require interactive input and output before starting a prompt loop."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def _path(console: Console, label: str) -> str:
    value = Prompt.ask(f"{label} (blank to go back)", console=console).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    if value.startswith("-"):
        value = "./" + value
    return value


def _command(choice: str, console: Console) -> list[str] | None:
    if choice == "10":
        path = _path(console, "Diagnostic report path")
        if not path:
            return None
        args = ["analyze", path, "--details"]
        if Confirm.ask("Expand all stack frames?", default=False, console=console):
            args.append("--full-stack")
        return args
    if choice in {"1", "2"}:
        path = _path(console, "Diagnostic report path")
        if not path:
            return None
        args = ["analyze", path]
        if choice == "2":
            model = Prompt.ask(
                "Ollama model", default="qwen2.5-coder:7b", console=console
            )
            args += ["--ai", f"--model={model}"]
        if Confirm.ask(
            "Save metadata in local history?", default=False, console=console
        ):
            args.append("--save")
        return args
    if choice == "3":
        target = _path(console, "Trusted local libFuzzer executable")
        if not target:
            return None
        corpus = _path(console, "Seed corpus directory")
        if not corpus:
            return None
        output = _path(console, "New output directory")
        if not output:
            return None
        seconds = IntPrompt.ask(
            "Run duration in seconds (1–3600)", default=30, console=console
        )
        if not Confirm.ask(
            "Run this executable with your user permissions?",
            default=False,
            console=console,
        ):
            return None
        return ["fuzz", target, corpus, "--output", output, "--seconds", str(seconds)]
    if choice == "4":
        path = _path(console, "LLVM coverage JSON path")
        return ["coverage", path] if path else None
    if choice == "8":
        manifest = _path(console, "Dataset manifest JSON path")
        if not manifest:
            return None
        config = _path(console, "Experiment config JSON path")
        return ["benchmark", manifest, "--config", config] if config else None
    return {"5": ["doctor"], "6": ["history"], "7": ["dedup"], "9": ["--help"]}.get(
        choice
    )


def run_menu(console: Console, execute: Callable[[list[str]], None]) -> None:
    """Display a red menu and dispatch selected actions without a shell."""
    console.print(
        Text(BANNER if console.width >= 54 else "CORRUPTIX", style="bold red")
    )
    console.print(Text(f"From crash to cause.  •  v{__version__}", style="red"))
    console.print("Choose a number and press Enter. Ctrl+C exits.")
    try:
        while True:
            table = Table(box=None, show_header=False, padding=(0, 2))
            table.add_column(style="bold red", no_wrap=True)
            table.add_column()
            table.add_column(style="dim")
            for key, label, description in OPTIONS:
                table.add_row(key, label, description)
            console.print(
                Panel(table, title="[bold red]CORRUPTIX[/]", border_style="red")
            )
            choice = Prompt.ask(
                "[red]Select[/]",
                choices=[item[0] for item in OPTIONS],
                default="0",
                console=console,
            )
            if choice == "0":
                break
            args = _command(choice, console)
            if args is None:
                continue
            console.print()
            execute(args)
            Prompt.ask("Press Enter to return to the menu", default="", console=console)
    except (EOFError, KeyboardInterrupt, typer.Abort):
        console.print()
    console.print("[red]Corruptix closed.[/]")
