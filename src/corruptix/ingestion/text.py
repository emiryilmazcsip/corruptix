"""Read bounded diagnostic text without following symbolic links."""

import os
import stat
from contextlib import ExitStack
from pathlib import Path

from corruptix.core.exceptions import ArtifactError


def read_diagnostic_text(path: Path, *, max_bytes: int) -> tuple[bytes, str]:
    """Return raw bytes and UTF-8 text from a regular, nonsymlink file."""
    candidate = Path(os.path.abspath(path))
    if any(part.is_symlink() for part in (candidate, *candidate.parents)):
        raise ArtifactError("Symbolic links are not accepted")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with ExitStack() as stack:
            parent = os.open(candidate.anchor, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, parent)
            for component in candidate.parts[1:-1]:
                parent = os.open(
                    component,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=parent,
                )
                stack.callback(os.close, parent)
            descriptor = os.open(candidate.name, flags, dir_fd=parent)
            stack.callback(os.close, descriptor)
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
