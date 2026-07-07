# vivutils-rs

A Rust implementation of [viv-utils](https://github.com/williballenthin/viv-utils), providing high-level utilities for binary analysis built on top of [vivisect-rs](https://github.com/Yeti-Sec/vivisect-rs). Includes emulator drivers, FLIRT signature matching, CFG analysis, and workspace helpers.

[![Rust](https://img.shields.io/badge/rust-1.75+-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

## Overview

vivutils-rs provides the analysis utilities that sit between the low-level vivisect framework and higher-level tools like [floss-rs](https://github.com/Yeti-Sec/floss-rs). It implements all in-scope Python viv-utils features plus Rust-specific additions like prefix-indexed FLIRT matching, full emulator snapshots, and typed calling conventions.

### Key Features

- **Emulator Drivers** — Full-coverage BFS, single-path, and debugger-style emulation drivers with hook/monitor infrastructure
- **FLIRT Matching** — Signature-based library function identification via [lancelot-flirt](https://github.com/williballenthin/lancelot), with prefix-indexed lookup
- **CFG Analysis** — Successor/predecessor caching, root/leaf block detection, fallthrough edge tracking
- **Workspace Emulator** — Workspace-aware emulation with TEB/PEB initialization, memory mapping, and API stubs (backed by [icicle-emu](https://github.com/icicle-emu/icicle-emu))
- **Calling Conventions** — cdecl, stdcall, thiscall, fastcall, ms64, sysv64 with argument extraction
- **Smart Caching** — Function basic block cache with workspace generation tracking for automatic invalidation on mutation
- **159 Tests** — Unit and integration tests covering all modules

## Architecture

```
src/
├── emulator/
│   ├── driver.rs           Emulator drivers (FullCoverage, SinglePath, Debugger)
│   ├── hooks.rs            Hook trait, FnHook, NamedHook, RecordingHook
│   ├── monitor.rs          Monitor trait, breakpoint/hit-count monitors
│   ├── calling_convention.rs  6 calling conventions with arg extraction
│   ├── workspace_emu.rs    Workspace-aware emulator (icicle-backed)
│   └── mod.rs              StopEmulation, BreakpointHit exceptions
├── cfg.rs                  CFG with successor/predecessor caching
├── basic_block.rs          BasicBlock wrapper with address containment
├── function.rs             Function/FunctionMut wrappers
├── index.rs                InstructionFunctionIndex (interval tree)
├── strings.rs              String extraction utilities
├── flirt.rs                FLIRT signature database and matching
├── hexdump.rs              Hex dump with duplicate line collapsing
├── debugger.rs             Register access wrapper
├── workspace.rs            WorkspaceConfig, metadata, version tracking
├── types.rs                FunctionApi, MemoryPermissions, BranchFlags
└── error.rs                Error types
```

### Emulator Driver Stack

```
                    ┌──────────────────────┐
                    │     Application      │  floss-rs, analysis tools
                    └──────────┬───────────┘
                               │
          ┌────────────────────┼────────────────────┐
          ▼                    ▼                    ▼
   ┌─────────────┐    ┌──────────────┐    ┌──────────────┐
   │FullCoverage │    │ SinglePath   │    │  Debugger    │
   │   Driver    │    │   Driver     │    │   Driver     │
   │ BFS explore │    │ A→B path    │    │ step/run/bp  │
   └──────┬──────┘    └──────┬───────┘    └──────┬───────┘
          │                  │                   │
          └──────────────────┼───────────────────┘
                             ▼
                    ┌──────────────────┐
                    │ WorkspaceEmulator│  Memory mapping, TEB/PEB,
                    │                  │  API stubs, monitors
                    └──────────┬───────┘
                               ▼
                    ┌──────────────────┐
                    │  IcicleEmulator  │  CPU emulation (icicle-vm)
                    └──────────────────┘
```

## Quick Start

```rust
use vivisect::core::VivWorkspace;
use vivutils::flirt;
use vivutils::cfg::CFG;

fn main() {
    // Load and analyze a binary
    let mut workspace = VivWorkspace::new();
    workspace.load_from_file(std::path::Path::new("sample.exe"))
        .expect("failed to load");
    workspace.analyze();

    // Build CFG for a function
    let func_va = workspace.get_functions()[0];
    let func = vivutils::Function::new(&workspace, func_va);
    let cfg = CFG::new(&func);
    for block in cfg.get_root_basic_blocks() {
        println!("Root block: {:#x}", block.va);
    }

    // Match FLIRT signatures
    let sig_paths = [std::path::Path::new("sigs/msvc.sig")];
    if let Ok(()) = flirt::register_flirt_signature_analyzers(&mut workspace, &sig_paths) {
        for (va, name) in flirt::get_library_functions(&workspace) {
            println!("Library: {:#x} {}", va, name);
        }
    }
}
```

## Building from Source

### Prerequisites

- Rust 1.75+ (`rustup update stable`)
- C compiler (for icicle native dependencies, when using `icicle` feature)

### Build Commands

```bash
# Debug build
cargo build

# Release build
cargo build --release

# Run tests
cargo test

# Build with icicle emulation support
cargo build --features icicle
```

## Dependencies

| Category | Crates |
|----------|--------|
| Binary Analysis | [`vivisect`](https://github.com/Yeti-Sec/vivisect-rs) (vivisect-rs) |
| Emulation | [`icicle-vm/cpu`](https://github.com/icicle-emu/icicle-emu) (optional, via `icicle` feature) |
| FLIRT | [`lancelot-flirt`](https://github.com/williballenthin/lancelot) |
| Data Structures | `intervaltree` |
| Serialization | `serde`, `serde_json` |
| Hashing | `md5` |
| Compression | `flate2` (`.pat.gz` signature files) |
| Error Handling | `thiserror` |
| Logging | `tracing` |

## Related Projects

- [vivisect-rs](https://github.com/Yeti-Sec/vivisect-rs) — Binary analysis framework (PE/ELF parsing, disassembly, emulation)
- [floss-rs](https://github.com/Yeti-Sec/floss-rs) — FLOSS string extraction (uses vivisect-rs + vivutils-rs)
- [capa-rs](https://github.com/Yeti-Sec/capa-rs) — Capability identification for executables

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding guidelines, and the contribution workflow.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and supported versions.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.

## Acknowledgments

- [viv-utils](https://github.com/williballenthin/viv-utils) by Willi Ballenthin (Mandiant/FireEye FLARE team) — the original Python implementation
- [lancelot](https://github.com/williballenthin/lancelot) by Willi Ballenthin — FLIRT signature parsing (`lancelot-flirt` crate)
- [icicle-emu](https://github.com/icicle-emu/icicle-emu) by mrexodia — SLEIGH-based CPU emulator
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) by NSA — SLEIGH processor specifications
