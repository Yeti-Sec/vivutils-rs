# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report security issues privately by emailing **security@yeti-sec.io** with:

- A description of the vulnerability and its potential impact.
- Steps to reproduce or a proof-of-concept (if available).
- Any suggested mitigations.

We aim to acknowledge reports within 48 hours and provide an initial assessment within 5 business days.

## Scope

vivutils-rs processes output from vivisect-rs, which parses untrusted binary files. Security-relevant areas include:

- **FLIRT matching** (`src/flirt.rs`) — pattern matching against binary data from untrusted files.
- **String extraction** (`src/strings.rs`) — reading memory from analysed binaries.
- **Emulator drivers** (`src/emulator/`) — executing emulated code from untrusted binaries.
- **CFG construction** (`src/cfg.rs`) — control flow analysis of untrusted code.

Out of scope: issues in upstream dependencies (vivisect-rs, lancelot-flirt, icicle-emu). Report those to their respective maintainers.
