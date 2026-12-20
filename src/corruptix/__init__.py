"""Local-first memory diagnostic report analysis."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("corruptix")
except PackageNotFoundError:
    __version__ = "0.5.3"
