"""Read bounded diagnostic text without following symbolic links."""

import os
import stat
from contextlib import ExitStack
from pathlib import Path

from corruptix.core.exceptions import ArtifactError


def _reject_links(candidate: Path) -> None:
    """Reject symbolic links and Windows directory junctions in a path."""
    for component in (candidate, *candidate.parents):
        if component.is_symlink() or os.path.isjunction(component):
            raise ArtifactError("Symbolic links and junctions are not accepted")


def _open_posix(candidate: Path, stack: ExitStack) -> int:
    """Open each path component without following symbolic links."""
    directory_flag = getattr(os, "O_DIRECTORY", None)
    nofollow_flag = getattr(os, "O_NOFOLLOW", None)
    if directory_flag is None or nofollow_flag is None:
        raise ArtifactError("Secure file opening is unavailable on this platform")
    parent = os.open(candidate.anchor, os.O_RDONLY | directory_flag)
    stack.callback(os.close, parent)
    for component in candidate.parts[1:-1]:
        parent = os.open(
            component,
            os.O_RDONLY | directory_flag | nofollow_flag,
            dir_fd=parent,
        )
        stack.callback(os.close, parent)
    descriptor = os.open(
        candidate.name,
        os.O_RDONLY | nofollow_flag | getattr(os, "O_NONBLOCK", 0),
        dir_fd=parent,
    )
    stack.callback(os.close, descriptor)
    return descriptor


def _open_windows(candidate: Path, stack: ExitStack) -> int:
    """Open a Windows file and verify its identity after link checks."""
    before = candidate.stat(follow_symlinks=False)
    descriptor = os.open(candidate, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    stack.callback(os.close, descriptor)
    opened = os.fstat(descriptor)
    if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
        raise ArtifactError("Artifact changed while opening")
    return descriptor


def read_diagnostic_text(path: Path, *, max_bytes: int) -> tuple[bytes, str]:
    """Return bounded UTF-8 text from a regular file, rejecting links."""
    candidate = Path(os.path.abspath(path))
    try:
        _reject_links(candidate)
        with ExitStack() as stack:
            descriptor = (
                _open_windows(candidate, stack)
                if os.name == "nt"
                else _open_posix(candidate, stack)
            )
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                raise ArtifactError("Artifact must be a regular file")
            if info.st_size == 0:
                raise ArtifactError("Artifact is empty")
            if info.st_size > max_bytes:
                raise ArtifactError(f"Artifact exceeds the {max_bytes} byte limit")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read(max_bytes + 1)
    except FileNotFoundError as exc:
        raise ArtifactError(f"File does not exist: {path}") from exc
    except OSError as exc:
        raise ArtifactError(f"Cannot open artifact: {exc.strerror}") from exc
    if not raw:
        raise ArtifactError("Artifact is empty")
    if len(raw) > max_bytes:
        raise ArtifactError(f"Artifact exceeds the {max_bytes} byte limit")
    if b"\x00" in raw:
        raise ArtifactError("Artifact contains NUL bytes and is not diagnostic text")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ArtifactError("Artifact is not valid UTF-8 text") from exc
    return raw, text
