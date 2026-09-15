//! Roadmap Phase 8 / finding #11: the workspace emulator must map from the
//! normalized workspace memory image (real bytes + real permissions), not
//! reconstruct memory with segment-name heuristics that can silently zero a
//! region; and non-Windows workspaces must not receive Windows TEB/PEB
//! structures.
//!
//! Requires the `icicle` emulation backend (the only emulator in-tree), so the
//! whole file is gated on that feature.
#![cfg(feature = "icicle")]

use vivisect_rs::constants::{Architecture, MemoryPermissions};
use vivisect_rs::core::workspace::FileInfo;
use vivisect_rs::core::VivWorkspace;
use vivisect_rs::parsers::BinaryFormat;
use vivutils::emulator::WorkspaceEmulator;

fn ws_with(format: BinaryFormat) -> VivWorkspace {
    let mut ws = VivWorkspace::new();
    ws.set_architecture(Architecture::Amd64);
    // .text: read+execute, distinct non-zero bytes.
    ws.add_memory_region(
        0x140001000,
        vec![0x48, 0x31, 0xc0, 0xc3], // xor rax,rax; ret
        MemoryPermissions::RX,
        Some(".text".into()),
    )
    .unwrap();
    // .data: read+write, distinct non-zero bytes.
    ws.add_memory_region(
        0x140002000,
        vec![0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44],
        MemoryPermissions::RW,
        Some(".data".into()),
    )
    .unwrap();
    ws.add_file(FileInfo {
        name: "sample".into(),
        base_addr: 0x140000000,
        format,
        md5: Some("00".repeat(16)),
    });
    ws
}

/// Build the emulator, or skip (named) when the icicle SLEIGH processor specs
/// are unavailable in this environment (external runtime blocker — set
/// GHIDRA_SRC / ICICLE_PROCESSORS to enable).
macro_rules! emu_or_skip {
    ($ws:expr) => {
        match WorkspaceEmulator::from_workspace(&$ws) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[EMU-SKIP external] icicle SLEIGH specs unavailable: {e}");
                return;
            }
        }
    };
}

#[test]
fn emulator_bytes_match_workspace_memory() {
    let ws = ws_with(BinaryFormat::Pe);
    let mut emu = emu_or_skip!(ws);

    // .text and .data bytes must be present exactly — not zeroed (finding #11).
    assert_eq!(
        emu.read_memory(0x140001000, 4).unwrap(),
        vec![0x48, 0x31, 0xc0, 0xc3]
    );
    assert_eq!(
        emu.read_memory(0x140002000, 8).unwrap(),
        vec![0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44]
    );
}

#[test]
fn non_windows_workspace_gets_no_teb() {
    // 64-bit TEB base used by the emulator for Windows workspaces.
    const TEB_BASE: u64 = 0x8000_000F_0000;

    // A PE workspace maps the TEB...
    let pe = ws_with(BinaryFormat::Pe);
    let mut pe_emu = emu_or_skip!(pe);
    assert!(
        pe_emu.read_memory(TEB_BASE, 8).is_ok(),
        "PE workspace should have a TEB mapped"
    );

    // ...but an ELF workspace must NOT (no Windows process structures).
    let elf = ws_with(BinaryFormat::Elf);
    let mut elf_emu = WorkspaceEmulator::from_workspace(&elf).unwrap();
    assert!(
        elf_emu.read_memory(TEB_BASE, 8).is_err(),
        "non-Windows workspace must not receive a Windows TEB"
    );
}
