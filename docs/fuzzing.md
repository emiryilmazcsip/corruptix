# Local fuzzing and coverage

Corruptix can run one **explicitly selected, trusted** libFuzzer executable against a copied seed corpus. This command executes the target with the current user's operating-system permissions. It does not build targets, choose targets, scan third-party systems, or execute imported diagnostic reports. Use a dedicated local account or container if the target is not trusted. The run is opt-in: no target executes during `analyze`, `coverage`, or `benchmark`.

The `fuzz` command checks that the target and seed files are regular files without symlinks or Windows junctions, copies up to 1,000 seed files (1 MiB each, 50 MiB total) into a **new** output directory, and passes bounded `-max_total_time`, `-timeout`, `-rss_limit_mb`, and `-max_len` options. It captures at most the last 1 MiB of target output. The input corpus is not modified. The local libFuzzer RSS limit is a libFuzzer setting, not a guaranteed operating-system memory limit. This initial runner assumes the selected executable implements the libFuzzer interface; it cannot prove instrumentation or confine all effects of a trusted program.

## Educational target on Linux or WSL2

The included `byte_record.cpp` accepts a small `CX:` record and contains no known intentional bug. Clang with libFuzzer, AddressSanitizer, `llvm-profdata`, and `llvm-cov` must be installed separately. From the repository root:

```sh
mkdir -p build runs
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address -fprofile-instr-generate -fcoverage-mapping examples/fuzz_targets/byte_record.cpp -o build/byte_record_fuzz
uv run corruptix fuzz build/byte_record_fuzz examples/fuzz_targets/seeds --output runs/demo --seconds 10 --json
llvm-profdata merge -sparse runs/demo/profiles/*.profraw -o runs/demo/merged.profdata
llvm-cov export build/byte_record_fuzz -instr-profile=runs/demo/merged.profdata > runs/demo/coverage.json
uv run corruptix coverage runs/demo/coverage.json --json
```

Use a new `--output` directory for each run. If a target produces an ASan report, `fuzz` attempts to classify it from `fuzz.log`; you can also run `uv run corruptix analyze runs/demo/fuzz.log --json`. A crash input, if produced, remains in `runs/demo/crashes/` and is never executed by Corruptix.

## Windows PowerShell

The Python commands work in PowerShell. Native Windows fuzzing requires a Clang/LLVM installation that includes libFuzzer and ASan for the target architecture. Toolchain availability varies; WSL2 is the supported fallback for the example build. With a compatible native toolchain:

```powershell
New-Item -ItemType Directory -Force .\build, .\runs | Out-Null
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address -fprofile-instr-generate -fcoverage-mapping .\examples\fuzz_targets\byte_record.cpp -o .\build\byte_record_fuzz.exe
uv run corruptix fuzz .\build\byte_record_fuzz.exe .\examples\fuzz_targets\seeds --output .\runs\demo --seconds 10 --json
$profiles = @(Get-ChildItem .\runs\demo\profiles\*.profraw | ForEach-Object FullName)
llvm-profdata merge -sparse $profiles -o .\runs\demo\merged.profdata
llvm-cov export .\build\byte_record_fuzz.exe -instr-profile=.\runs\demo\merged.profdata | Set-Content -Encoding utf8 .\runs\demo\coverage.json
uv run corruptix coverage .\runs\demo\coverage.json --json
```

The `coverage` command only reads an existing UTF-8 `llvm-cov export` JSON file. It validates a 20 MiB input limit, computes line and available branch percentages from counts, and reports source basenames with path hashes instead of absolute source paths. A percentage measures coverage of this instrumented run, not the quality of crash classification or the absence of bugs. Keep development coverage and future held-out diagnostic benchmarks separate.

Neither command sends files to a cloud service. Logs, crash inputs, and coverage profiles remain in the local run directory. Review them for private data before sharing. The cloud development environment did not have Clang or `llvm-cov`; its tests use a controlled local subprocess and synthetic coverage export. The user subsequently validated the full workflow on WSL2 Ubuntu with LLVM 21.1.8: the educational safe target completed, LLVM export 3.0.1 imported successfully, and a separate deliberately faulty local harness produced one crash artifact classified as heap-buffer-overflow. These are workflow checks, not reliability benchmarks. Native Windows LLVM validation remains outstanding.
