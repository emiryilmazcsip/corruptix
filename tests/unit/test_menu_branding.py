"""Red branding and small-terminal behavior."""

from io import StringIO

from pytest import MonkeyPatch
from rich.console import Console

from corruptix.cli.menu import run_menu


def test_banner_uses_red_and_respects_no_color(monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr("corruptix.cli.menu.Prompt.ask", lambda *a, **kw: "0")
    for no_color in (False, True):
        output = StringIO()
        console = Console(
            file=output,
            force_terminal=True,
            color_system="standard",
            no_color=no_color,
            width=45,
            _environ={},
        )
        run_menu(console, lambda args: None)
        text = output.getvalue()
        assert "CORRUPTIX" in text
        assert ("\x1b[1;31m" in text) is not no_color
