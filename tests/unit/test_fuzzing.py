"""Controlled subprocess and corpus isolation tests for local fuzzing."""

import sys
from pathlib import Path

import pytest

from corruptix.core.exceptions import FuzzRunError
from corruptix.fuzzing.libfuzzer import FuzzSettings, run_libfuzzer


def _python_target() -> Path:
    return Path(sys.executable).resolve()


def test_fuzz_run_copies_seeds_and_triages_asan_log(tmp_path: Path) -> None:
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "one").write_bytes(b"original")
    script = """
import pathlib
import sys
assert pathlib.Path(sys.argv[1], 'one').read_bytes() == b'original'
prefix = next(x.split('=', 1)[1] for x in sys.argv if x.startswith('-artifact_prefix='))
pathlib.Path(prefix, 'crash-example').write_bytes(b'case')
print('==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x12345678')
print('READ of size 1 at 0x12345678 thread T0')
print('    #0 0x1234 in read_value example.c:10')
sys.exit(77)
"""
    output = tmp_path / "run"
    result = run_libfuzzer(
        _python_target(),
        seeds,
        output,
        settings=FuzzSettings(seconds=2),
        target_args=("-c", script),
    )
    assert result.status == "crash"
    assert result.classification == "heap-use-after-free"
    assert len(result.crash_artifacts) == 1
    assert result.output_dir == str(output)
    assert len(result.seed_manifest_sha256) == 64
    assert result.seconds_limit == 2
    assert (seeds / "one").read_bytes() == b"original"
    assert sorted(path.name for path in seeds.iterdir()) == ["one"]
    assert (output / "corpus" / "one").read_bytes() == b"original"
    assert (output / "fuzz.log").is_file()


def test_fuzz_rejects_existing_output_and_limit_override(tmp_path: Path) -> None:
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "one").write_bytes(b"a")
    output = tmp_path / "run"
    output.mkdir()
    with pytest.raises(FuzzRunError, match="already exists"):
        run_libfuzzer(_python_target(), seeds, output)
    with pytest.raises(FuzzRunError, match="override"):
        run_libfuzzer(
            _python_target(),
            seeds,
            tmp_path / "new",
            target_args=("-max_total_time=999",),
        )
    assert not (tmp_path / "new").exists()


def test_fuzz_rejects_symlink_seed_and_output_inside_corpus(tmp_path: Path) -> None:
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "one").write_bytes(b"a")
    with pytest.raises(FuzzRunError, match="outside"):
        run_libfuzzer(_python_target(), seeds, seeds / "run")
    link = seeds / "linked"
    try:
        link.symlink_to(seeds / "one")
    except PermissionError:
        pytest.skip("Symbolic link creation is unavailable")
    with pytest.raises(FuzzRunError, match="Symbolic links"):
        run_libfuzzer(_python_target(), seeds, tmp_path / "run")


def test_fuzz_hard_timeout_stops_local_target(tmp_path: Path) -> None:
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "one").write_bytes(b"a")
    result = run_libfuzzer(
        _python_target(),
        seeds,
        tmp_path / "run",
        settings=FuzzSettings(seconds=1),
        target_args=("-c", "import time; time.sleep(10)"),
    )
    assert result.status == "timeout"
    assert result.elapsed_seconds < 10


def test_fuzz_log_is_bounded_and_keeps_crash_tail(tmp_path: Path) -> None:
    seeds = tmp_path / "seeds"
    seeds.mkdir()
    (seeds / "one").write_bytes(b"a")
    script = """
import sys
sys.stdout.write('A' * 1200000 + '\\n')
print('==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x12345678')
print('READ of size 1 at 0x12345678 thread T0')
print('    #0 0x1234 in read_value example.c:10')
"""
    result = run_libfuzzer(
        _python_target(),
        seeds,
        tmp_path / "run",
        settings=FuzzSettings(seconds=2),
        target_args=("-c", script),
    )
    assert result.log_truncated is True
    assert result.classification == "heap-use-after-free"
    assert Path(result.log_path).stat().st_size <= 1024 * 1024
