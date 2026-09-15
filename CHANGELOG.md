# Changelog

All notable changes to vivutils-rs will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Fixed

- Fixed icicle feature passthrough to `vivisect_rs` dependency.
- Fixed `BasicBlock.instructions()` to read 16 bytes for disassembler context instead of remaining block bytes, preventing truncated instruction decoding at block boundaries.

### Changed

- Switched `lancelot-flirt` from vendored copy to crates.io (`0.9`).
- Renamed `CallingConvention::from_str` to `CallingConvention::from_name` to avoid shadowing `std::str::FromStr`.
- `FlirtDatabase::default()` now returns an empty database; use `FlirtDatabase::with_known_apis()` for pre-seeded common API names.
- Removed `Debugger::with_mode()` — use `Debugger::new()` instead (mode is auto-detected from pointer size).
- Replaced wildcard `pub use types::*` re-export with explicit items to prevent `CallingConvention` type alias from shadowing the enum.
- Added `#[must_use]` to all public functions returning `Result` or `Option`.

### Added

- Unit tests for 4 previously untested core modules.
- CI workflow, `CONTRIBUTING.md`, and `SECURITY.md`.
- Packaging script (`package-for-github.sh`) for GitHub release preparation.

## [0.1.0] — 2026-04-01

### Added

- **Emulator drivers** — `FullCoverageDriver` (BFS exploration), `SinglePathDriver` (A→B path), `DebuggerDriver` (step/run/breakpoint) with snapshot support.
- **Hook infrastructure** — `Hook` trait, `FnHook`, `NamedHook`, `RecordingHook` for intercepting emulated calls.
- **Monitor infrastructure** — `Monitor` trait, `MaxInsnMonitor`, `MaxHitMonitor`, `BreakpointMonitor`, `MnemonicMonitor`.
- **Calling conventions** — `cdecl`, `stdcall`, `thiscall`, `fastcall`, `ms64`, `sysv64` with typed argument extraction.
- **Workspace emulator** (`icicle` feature) — `WorkspaceEmulator` backed by icicle-emu with TEB/PEB initialization, memory mapping, and Windows API stubs.
- **CFG analysis** — `CFG` with successor/predecessor caching, root/leaf block detection, fallthrough edge tracking.
- **`InstructionFunctionIndex`** — Interval-tree-based VA→function lookup with optional function filter.
- **FLIRT signature matching** — `FlirtDatabase`, prefix-indexed lookup, `.sig`/`.pat`/`.pat.gz` loading, confidence scoring.
- **String utilities** — `get_strings`, `read_string`, `read_unicode_string`, `get_function_constants`, cross-reference helpers.
- **`Hexdump`** — Memory visualization with duplicate-line collapsing.
- **`Debugger`** — Register/memory convenience wrapper over a workspace.
- **Workspace helpers** — `WorkspaceConfig`, version tracking, MD5 computation, metadata access.
- **159 tests** — Unit and integration tests covering all modules.
- **Cross-platform** — Builds on Windows, Linux, and macOS.

[0.1.0]: https://github.com/Yeti-Sec/vivutils-rs/releases/tag/v0.1.0
