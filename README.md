# Silence-BinaryCore

PE header and section analysis · C11 · v1.0.0 · MIT · Silence

## What it does

PE machine, section bounds, sample entropy (first 1 MiB per section), ASLR/NX/CFG header flags and certificate table presence.

Read-only input; local dark HTML report; no telemetry or network dependencies. The report uses HTML and CSS only, with a reduced-motion option. Input size limit: 128 MiB. Existing report files are not overwritten.

## Windows x64

Prerequisites: Visual Studio 2022 Build Tools with Desktop development with C++, Windows SDK, and CMake 3.20+.

Run `build.cmd` in this folder, or use the commands below from a Developer Command Prompt / PowerShell where the build tools are available.

```cmd
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Run `run.cmd` or execute:

```cmd
build\Release\BinaryCore.exe "C:\path\to\input" "report.html"
```

The input is a PE32/PE32+ EXE or DLL. Without arguments, the CLI asks for the input path. A second positional argument selects the output file. Choose a fresh report filename for each run. C and C++ builds use narrow command-line paths; some non-ASCII Windows paths may require copying the input to an ASCII-only path.

## Scope and limitations

Does not verify Authenticode signatures, analyze process memory or determine whether a file is malware.

Use only files and captures you own or have permission to analyze. This is an independent educational/defensive baseline, not a certified security product. No compiled Windows EXE is bundled. GitHub Actions builds and tests the project on Windows and uploads an artifact when CI succeeds.

## License

MIT — Silence.
