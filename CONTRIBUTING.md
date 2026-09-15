# Contributing to vivutils-rs

Thank you for your interest in contributing!

## Getting Started

### Prerequisites

- Rust 1.75+ (`rustup update stable`)
- A C compiler (required by capstone's build script, which vivisect-rs depends on).

### Clone and build

```bash
git clone https://github.com/Yeti-Sec/vivutils-rs.git
cd vivutils-rs
cargo build
cargo test --lib
```

### Icicle emulation (optional)

The `icicle` feature passes through to vivisect-rs's icicle backend:

```bash
cargo build --features icicle
```

### Developing against a local vivisect-rs checkout

`vivutils-rs` depends on `vivisect-rs` via a pinned git revision. To iterate on both crates
together, add a `[patch]` section to your own **uncommitted** `.cargo/config.toml` (or a local
`Cargo.toml` override) rather than editing the repository's `Cargo.toml`:

```toml
[patch."https://github.com/Yeti-Sec/vivisect-rs.git"]
vivisect = { path = "/path/to/your/vivisect-rs/checkout" }
```

## Development Workflow

1. Fork the repository and create a feature branch.
2. Make your changes and add tests where appropriate.
3. Run the quality gate before opening a PR:

```bash
cargo fmt --all -- --check
cargo clippy -- -D warnings
cargo test --lib
```

4. Open a pull request against `main` with a clear description.

## Code Style

- Follow standard Rust idioms (`rustfmt` enforces formatting).
- Clippy warnings are treated as errors in CI — run `cargo clippy` locally first.
- Use `thiserror` for library errors; propagate via `VivUtilsResult<T>`.
- No `.unwrap()` in production paths — use `.expect("reason")` for infallible cases, `?` for fallible.
- Use `tracing::` (not `log::`) for all diagnostic output.

## Reporting Issues

Please use [GitHub Issues](https://github.com/Yeti-Sec/vivutils-rs/issues). Include the version, OS, and a minimal reproducer.
