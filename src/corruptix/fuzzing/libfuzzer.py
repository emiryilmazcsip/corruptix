"""Bounded, single-target local libFuzzer orchestration."""

import hashlib
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

import psutil
from pydantic import BaseModel, ConfigDict

from corruptix.core.analysis import analyze_report
from corruptix.core.config import AppConfig
from corruptix.core.exceptions import ArtifactError, CorruptixError, FuzzRunError
from corruptix.ingestion.text import _reject_links

MAX_SEEDS = 1000
MAX_SEED_BYTES = 1024 * 1024
MAX_TOTAL_SEED_BYTES = 50 * 1024 * 1024
MAX_LOG_BYTES = 1024 * 1024
MAX_TARGET_BYTES = 100 * 1024 * 1024
HARD_GRACE_SECONDS = 3


def _reject_run_links(path: Path) -> None:
    try:
        _reject_links(path)
    except ArtifactError as exc:
        raise FuzzRunError(str(exc)) from exc


@dataclass(frozen=True, slots=True)
class FuzzSettings:
    """Resource limits for one explicitly requested local run."""

    seconds: int = 30
    input_timeout: int = 5
    rss_limit_mb: int = 1024
    max_len: int = 4096

    def validate(self) -> None:
        """Reject missing or excessive limits before running a target."""
        for value, low, high, label in (
            (self.seconds, 1, 3600, "seconds"),
            (self.input_timeout, 1, 60, "input timeout"),
            (self.rss_limit_mb, 64, 32768, "RSS limit"),
            (self.max_len, 1, MAX_SEED_BYTES, "maximum input length"),
        ):
            if not low <= value <= high:
                raise FuzzRunError(f"{label} must be between {low} and {high}")


class CrashArtifact(BaseModel):
    """Identifier for one crash input produced in a local run."""

    model_config = ConfigDict(frozen=True)
    name: str
    sha256: str
    size_bytes: int


class FuzzRunResult(BaseModel):
    """Observed result of one bounded local fuzzing session."""

    model_config = ConfigDict(frozen=True)
    schema_version: Literal["0.7"] = "0.7"
    engine: Literal["libfuzzer"] = "libfuzzer"
    target_sha256: str
    seed_manifest_sha256: str
    seed_count: int
    seconds_limit: int
    input_timeout: int
    rss_limit_mb: int
    max_len: int
    status: Literal["completed", "crash", "timeout", "target_error"]
    exit_code: int
    elapsed_seconds: float
    output_dir: str
    log_path: str
    profile_directory: str
    log_truncated: bool
    crash_artifacts: list[CrashArtifact]
    classification: str | None
    fingerprint: str | None


def _bounded_file(path: Path, limit: int) -> bytes:
    """Read a regular file with a size and identity check, without following links."""
    _reject_run_links(path)
    try:
        before = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode):
            raise FuzzRunError(f"Expected a regular file: {path.name}")
        if before.st_size > limit:
            raise FuzzRunError(f"File exceeds the {limit} byte limit: {path.name}")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise FuzzRunError("File changed while opening")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise FuzzRunError(f"Cannot read local file: {path.name}") from exc
    if len(data) > limit:
        raise FuzzRunError(f"File exceeds the {limit} byte limit: {path.name}")
    return data


def _seed_files(corpus: Path, output: Path) -> list[tuple[str, bytes]]:
    """Load a small flat seed corpus before creating a run directory."""
    _reject_run_links(corpus)
    if not corpus.is_dir():
        raise FuzzRunError("Seed corpus must be an existing directory")
    if output.is_relative_to(corpus):
        raise FuzzRunError("Output directory must be outside the seed corpus")
    try:
        paths = sorted(corpus.iterdir())
    except OSError as exc:
        raise FuzzRunError("Cannot list seed corpus") from exc
    if not 1 <= len(paths) <= MAX_SEEDS:
        raise FuzzRunError(f"Seed corpus must contain 1 to {MAX_SEEDS} files")
    seeds: list[tuple[str, bytes]] = []
    total = 0
    for path in paths:
        data = _bounded_file(path, MAX_SEED_BYTES)
        total += len(data)
        if total > MAX_TOTAL_SEED_BYTES:
            raise FuzzRunError("Seed corpus exceeds total size limit")
        seeds.append((path.name, data))
    return seeds


def _kill_tree(process: subprocess.Popen[bytes]) -> None:
    """Stop the selected target and its children after a hard timeout."""
    if sys.platform != "win32":
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            if process.poll() is None:
                process.kill()
        return
    try:
        parent = psutil.Process(process.pid)
        for child in parent.children(recursive=True):
            try:
                child.kill()
            except psutil.Error:
                pass
        parent.kill()
    except psutil.Error:
        if process.poll() is None:
            process.kill()


def _crash_artifacts(directory: Path) -> list[CrashArtifact]:
    """Hash bounded crash inputs without interpreting or executing them."""
    try:
        paths = sorted(directory.iterdir())
    except OSError as exc:
        raise FuzzRunError("Cannot list crash artifacts") from exc
    if len(paths) > MAX_SEEDS:
        raise FuzzRunError("Too many crash artifacts")
    artifacts = []
    for path in paths:
        data = _bounded_file(path, MAX_SEED_BYTES)
        artifacts.append(
            CrashArtifact(
                name=path.name,
                sha256=hashlib.sha256(data).hexdigest(),
                size_bytes=len(data),
            )
        )
    return artifacts


def run_libfuzzer(
    target: Path,
    corpus: Path,
    output: Path,
    *,
    settings: FuzzSettings = FuzzSettings(),
    target_args: tuple[str, ...] = (),
) -> FuzzRunResult:
    """Run one trusted target on a copied corpus, with no shell or auto-discovery."""
    settings.validate()
    try:
        target = Path(os.path.abspath(target))
        corpus = Path(os.path.abspath(corpus))
        output = Path(os.path.abspath(output))
    except ValueError as exc:
        raise FuzzRunError("Invalid local path") from exc
    target_data = _bounded_file(target, MAX_TARGET_BYTES)
    if os.name != "nt" and not os.access(target, os.X_OK):
        raise FuzzRunError("Target is not executable")
    for arg in target_args:
        if any(
            arg.startswith(flag)
            for flag in (
                "-max_total_time",
                "-timeout",
                "-rss_limit_mb",
                "-artifact_prefix",
                "-max_len",
                "-jobs",
                "-workers",
            )
        ):
            raise FuzzRunError("Target arguments cannot override fuzzing limits")
    seeds = _seed_files(corpus, output)
    seed_manifest = hashlib.sha256()
    for name, data in seeds:
        seed_manifest.update(os.fsencode(name))
        seed_manifest.update(b"\0")
        seed_manifest.update(hashlib.sha256(data).digest())
    _reject_run_links(output)
    if output.exists():
        raise FuzzRunError("Output directory already exists")
    try:
        output.mkdir()
        working_corpus = output / "corpus"
        crashes = output / "crashes"
        profiles = output / "profiles"
        working_corpus.mkdir()
        crashes.mkdir()
        profiles.mkdir()
        for name, data in seeds:
            (working_corpus / name).write_bytes(data)
    except OSError as exc:
        raise FuzzRunError("Cannot create local fuzz run directory") from exc
    command = [
        str(target),
        *target_args,
        str(working_corpus),
        f"-max_total_time={settings.seconds}",
        f"-timeout={settings.input_timeout}",
        f"-rss_limit_mb={settings.rss_limit_mb}",
        f"-max_len={settings.max_len}",
        f"-artifact_prefix={crashes}{os.sep}",
        "-print_final_stats=1",
    ]
    output_buffer = bytearray()
    truncated = False

    def drain(stream: BinaryIO) -> None:
        nonlocal truncated
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            output_buffer.extend(chunk)
            if len(output_buffer) > MAX_LOG_BYTES:
                del output_buffer[:-MAX_LOG_BYTES]
                truncated = True

    start = time.monotonic()
    environment = os.environ.copy()
    environment["LLVM_PROFILE_FILE"] = str(profiles / "run-%p.profraw")
    try:
        process = subprocess.Popen(
            command,
            cwd=output,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            shell=False,
            start_new_session=os.name != "nt",
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
    except (OSError, ValueError) as exc:
        raise FuzzRunError("Cannot start selected local target") from exc
    assert process.stdout is not None
    reader = threading.Thread(target=drain, args=(process.stdout,), daemon=True)
    reader.start()
    timed_out = False
    try:
        exit_code = process.wait(timeout=settings.seconds + HARD_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(process)
        exit_code = process.wait(timeout=10)
    reader.join(timeout=5)
    if reader.is_alive():
        _kill_tree(process)
        reader.join(timeout=5)
    process.stdout.close()
    if reader.is_alive():
        raise FuzzRunError("Target output stream did not close")
    data = bytes(output_buffer)
    if truncated and b"\n" in data:
        data = data.split(b"\n", 1)[1]
    log_path = output / "fuzz.log"
    try:
        log_path.write_bytes(data)
    except OSError as exc:
        raise FuzzRunError("Cannot save local fuzz log") from exc
    artifacts = _crash_artifacts(crashes)
    classification = fingerprint = None
    if b"ERROR: AddressSanitizer:" in data:
        try:
            analysis = analyze_report(
                log_path, AppConfig(max_artifact_bytes=MAX_LOG_BYTES)
            )
            classification = analysis.finding.classification
            fingerprint = analysis.fingerprint
        except CorruptixError:
            pass
    status: Literal["completed", "crash", "timeout", "target_error"]
    if timed_out:
        status = "timeout"
    elif artifacts or classification is not None:
        status = "crash"
    elif exit_code == 0:
        status = "completed"
    else:
        status = "target_error"
    return FuzzRunResult(
        target_sha256=hashlib.sha256(target_data).hexdigest(),
        seed_manifest_sha256=seed_manifest.hexdigest(),
        seed_count=len(seeds),
        seconds_limit=settings.seconds,
        input_timeout=settings.input_timeout,
        rss_limit_mb=settings.rss_limit_mb,
        max_len=settings.max_len,
        status=status,
        exit_code=exit_code,
        elapsed_seconds=round(time.monotonic() - start, 3),
        output_dir=str(output),
        log_path=str(log_path),
        profile_directory=str(profiles),
        log_truncated=truncated,
        crash_artifacts=artifacts,
        classification=classification,
        fingerprint=fingerprint,
    )
