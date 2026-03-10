# rust-vivutils

Rust utilities for binary analysis built on top of [rust-vivisect](https://github.com/yeti-sec/rust-vivisect). Provides CFG construction, emulation helpers, FLIRT signature matching, and workspace utilities.

[![Rust](https://img.shields.io/badge/rust-1.75+-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/yeti-sec/rust-vivutils/actions/workflows/ci.yml/badge.svg)](https://github.com/yeti-sec/rust-vivutils/actions)

## Features

- **CFG construction** — Build control flow graphs from vivisect workspaces
- **Emulation helpers** — Calling conventions, hooks, monitors, workspace emulation
- **FLIRT signature matching** — IDA-compatible FLIRT `.sig` file parsing and matching via `lancelot-flirt`
- **String extraction** — Binary string detection and classification
- **Workspace utilities** — Function enumeration, basic block analysis, hexdump

## Architecture

| Module | Purpose |
|--------|---------|
| `cfg.rs` | Control flow graph construction from vivisect workspace |
| `emulator/` | Emulation driver, calling conventions, hooks, monitors |
| `flirt.rs` | FLIRT signature loading and function matching |
| `strings.rs` | String detection and extraction |
| `workspace.rs` | Workspace utilities and function enumeration |
| `basic_block.rs` | Basic block analysis |
| `function.rs` | Function-level analysis helpers |
| `hexdump.rs` | Hex dump formatting |
| `index.rs` | Address indexing |

### Vendored Dependencies (in `deps/`)

| Directory | Purpose |
|-----------|---------|
| `deps/lancelot-flirt` | IDA FLIRT `.sig` file parser and pattern matcher |
| `deps/rust-vivisect` | Binary analysis framework (disassembly, CFG, emulation) |
| `deps/rust-icicle-emu` | Icicle CPU emulator (optional, for `icicle` feature) |

## Quick Start

```bash
# Build
cargo build --release

# Build with icicle emulation support
cargo build --release --features icicle

# Run tests
cargo test

# Run examples
cargo run --example analyze_binary -- sample.exe
```

## API Usage

```rust
use vivutils::workspace::VivWorkspace;
use vivutils::cfg::Cfg;
use vivutils::flirt::FlirtMatcher;

fn main() -> anyhow::Result<()> {
    // Load and analyze a binary
    let ws = VivWorkspace::from_file("sample.exe")?;

    // Build CFG for a function
    let cfg = Cfg::from_workspace(&ws, 0x401000)?;
    println!("Basic blocks: {}", cfg.basic_blocks.len());

    // Match FLIRT signatures
    let matcher = FlirtMatcher::from_sig_file("signatures.sig")?;
    let matches = matcher.match_workspace(&ws);
    for m in &matches {
        println!("  0x{:x}: {}", m.address, m.name);
    }

    Ok(())
}
```

## Building from Source

### Prerequisites

- Rust 1.75+
- C compiler (for native dependencies)

```bash
cargo build --release                    # Default features
cargo build --release --features icicle  # With emulation
cargo test                               # Run all tests
```

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for details.
