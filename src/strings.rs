//! String extraction and memory utilities.
//!
//! This module provides utilities for:
//! - String extraction (ASCII and Unicode)
//! - Memory reading with bounds checking
//! - Location and opcode navigation
//! - Cross-reference utilities including fallthrough edges

use crate::error::{VivUtilsError, VivUtilsResult};
use crate::types::Address;
use vivisect_rs::constants::{BranchFlags, LocationType};
use vivisect_rs::core::VivWorkspace;
use vivisect_rs::envi::Opcode;

/// A string found in the binary.
#[derive(Debug, Clone)]
pub struct StringEntry {
    /// Virtual address of the string.
    pub va: Address,
    /// The string content.
    pub content: String,
    /// String encoding.
    pub encoding: StringEncoding,
}

/// String encoding type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEncoding {
    /// ASCII encoding.
    Ascii,
    /// Unicode (UTF-16LE) encoding.
    Unicode,
}

/// Get all strings defined in the workspace.
///
/// Iterates over all locations in the workspace and extracts strings
/// (both ASCII and Unicode).
pub fn get_strings(workspace: &VivWorkspace) -> Vec<StringEntry> {
    let mut strings = Vec::new();

    // Iterate over all locations to find strings
    for (addr, loc) in workspace.locations_iter() {
        match loc.ltype {
            LocationType::String => {
                // ASCII string
                if let Some(content) = &loc.tinfo {
                    strings.push(StringEntry {
                        va: *addr,
                        content: content.clone(),
                        encoding: StringEncoding::Ascii,
                    });
                } else {
                    // Try to read the string from memory if tinfo is not set
                    if let Some(content) = read_string(workspace, *addr, loc.size.max(256)) {
                        strings.push(StringEntry {
                            va: *addr,
                            content,
                            encoding: StringEncoding::Ascii,
                        });
                    }
                }
            }
            LocationType::Unicode => {
                // Unicode string
                if let Some(content) = &loc.tinfo {
                    strings.push(StringEntry {
                        va: *addr,
                        content: content.clone(),
                        encoding: StringEncoding::Unicode,
                    });
                } else {
                    // Try to read the string from memory if tinfo is not set
                    if let Some(content) = read_unicode_string(workspace, *addr, loc.size.max(256))
                    {
                        strings.push(StringEntry {
                            va: *addr,
                            content,
                            encoding: StringEncoding::Unicode,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    strings
}

/// Check if an address is a valid memory address in the workspace.
pub fn is_valid_address(workspace: &VivWorkspace, va: Address) -> bool {
    workspace.read_memory(va, 1).is_ok()
}

/// Read a null-terminated ASCII string from memory.
#[must_use]
pub fn read_string(workspace: &VivWorkspace, va: Address, max_len: usize) -> Option<String> {
    tracing::trace!("[strings] read_string: addr={:#x}", va);
    if let Ok(bytes) = workspace.read_memory(va, max_len) {
        // Find null terminator
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let result = String::from_utf8(bytes[..end].to_vec()).ok();
        if let Some(ref s) = result {
            tracing::trace!(
                "[strings] read_string: addr={:#x}, len={}, value={:?}",
                va,
                s.len(),
                s
            );
        }
        result
    } else {
        None
    }
}

/// Read a null-terminated Unicode (UTF-16LE) string from memory.
#[must_use]
pub fn read_unicode_string(
    workspace: &VivWorkspace,
    va: Address,
    max_len: usize,
) -> Option<String> {
    tracing::trace!("[strings] read_unicode_string: addr={:#x}", va);
    if let Ok(bytes) = workspace.read_memory(va, max_len * 2) {
        let u16_chars: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .take_while(|&c| c != 0)
            .collect();
        String::from_utf16(&u16_chars).ok()
    } else {
        None
    }
}

/// Get function constants (immediate values that are not valid addresses).
pub fn get_function_constants(workspace: &VivWorkspace, func_va: Address) -> Vec<u64> {
    use crate::function::Function;

    let func = Function::new(workspace, func_va);
    let mut constants = Vec::new();

    for bb in func.basic_blocks() {
        for op in bb.instructions(workspace) {
            for i in 0..op.operand_count() {
                if let Some(operand) = op.get_operand(i) {
                    if operand.is_immed() {
                        if let Some(val) = operand.get_value(&op) {
                            if !is_valid_address(workspace, val) {
                                constants.push(val);
                            }
                        }
                    }
                }
            }
        }
    }

    tracing::trace!(
        "[strings] get_function_constants: func={:#x}, count={}",
        func_va,
        constants.len()
    );
    constants
}

/// Re-export of location type from vivisect-rs for convenience.
pub mod loc_type {
    pub use vivisect_rs::constants::LocationType;
}

/// XRef type constants.
pub mod xref_type {
    pub use vivisect_rs::constants::RefType;
}

/// A location in the workspace.
/// This is a wrapper around vivisect-rs's Location for API compatibility.
#[derive(Debug, Clone)]
pub struct Location {
    /// Virtual address.
    pub va: Address,
    /// Size of the location.
    pub size: usize,
    /// Location type.
    pub ltype: LocationType,
    /// Type-specific info.
    pub tinfo: Option<String>,
}

/// An XRef (cross-reference) in the workspace.
#[derive(Debug, Clone)]
pub struct XRef {
    /// Source address.
    pub from_va: Address,
    /// Target address.
    pub to_va: Address,
    /// Reference type.
    pub ref_type: vivisect_rs::constants::RefType,
    /// Branch flags.
    pub flags: BranchFlags,
}

/// Get the previous location before the given address.
///
/// This is used for finding the instruction that precedes a given address,
/// which is essential for CFG predecessor calculations.
#[must_use]
pub fn get_prev_loc(workspace: &VivWorkspace, va: Address) -> VivUtilsResult<Location> {
    // Determine the address just before this location (or before `va` if there
    // is no location at `va`).
    let probe = match workspace.get_location(va) {
        Some(loc) if loc.va > 0 => loc.va - 1,
        Some(_) => return Err(VivUtilsError::LocationNotFound { address: va }),
        None if va > 0 => va - 1,
        None => return Err(VivUtilsError::LocationNotFound { address: va }),
    };

    // Resolve the location *containing* `probe` (Python getLocation(va - 1)
    // semantics). The predecessor instruction is usually multi-byte, so
    // `probe` lands in its middle; an exact-start lookup here would drop the
    // predecessor entirely (review finding #5).
    if let Some(prev) = workspace.get_location_containing(probe) {
        return Ok(Location {
            va: prev.va,
            size: prev.size,
            ltype: prev.ltype,
            tinfo: prev.tinfo.clone(),
        });
    }

    Err(VivUtilsError::LocationNotFound { address: va })
}

/// Get the previous opcode before the given address.
///
/// Returns an error if the previous location is not an instruction.
/// Note: This requires creating a disassembler for the workspace's architecture.
#[must_use]
pub fn get_prev_opcode(workspace: &VivWorkspace, va: Address) -> VivUtilsResult<Opcode> {
    let prev_loc = get_prev_loc(workspace, va)?;

    if prev_loc.ltype != LocationType::Op {
        return Err(VivUtilsError::InvalidInstruction { address: va });
    }

    // Decode via the workspace's authoritative decoder (review finding #7):
    // vivutils no longer instantiates its own X86Disassembler / picks a mode.
    parse_opcode(workspace, prev_loc.va)
}

/// Parse an opcode at the given address using the workspace's architecture
/// decoder.
#[must_use]
pub fn parse_opcode(workspace: &VivWorkspace, va: Address) -> VivUtilsResult<Opcode> {
    workspace
        .parse_opcode(va)
        .map_err(|_| VivUtilsError::InvalidInstruction { address: va })
}

/// Get all xrefs from an address, including fallthrough instructions.
///
/// Vivisect doesn't consider fallthroughs as xrefs, but we need them
/// for proper CFG construction.
pub fn get_all_xrefs_from(workspace: &VivWorkspace, va: Address) -> Vec<XRef> {
    use vivisect_rs::constants::RefType;

    let mut xrefs = Vec::new();

    // Parse the opcode at this address
    if let Ok(op) = parse_opcode(workspace, va) {
        // Get branches from the opcode
        for (target, flags) in op.get_branches() {
            if let Some(to_va) = target {
                // Skip procedure calls for CFG purposes
                if !flags.contains(BranchFlags::PROC) {
                    xrefs.push(XRef {
                        from_va: va,
                        to_va,
                        ref_type: RefType::Code,
                        flags,
                    });
                }
            }
        }

        // Add fallthrough if the instruction doesn't end control flow
        if op.falls_through() {
            let next_va = va + op.size as u64;
            // Check if we already have this as a branch target
            if !xrefs.iter().any(|x| x.to_va == next_va) {
                xrefs.push(XRef {
                    from_va: va,
                    to_va: next_va,
                    ref_type: RefType::Code,
                    flags: BranchFlags::FALL,
                });
            }
        }
    }

    xrefs
}

/// Get all xrefs to an address, including fallthrough instructions.
///
/// Vivisect doesn't consider fallthroughs as xrefs, but we need them
/// for proper CFG predecessor calculation.
pub fn get_all_xrefs_to(workspace: &VivWorkspace, va: Address) -> Vec<XRef> {
    use vivisect_rs::constants::RefType;

    let mut xrefs = Vec::new();

    // First get the standard xrefs to this address
    for (from_va, ref_type) in workspace.get_xrefs_to(va) {
        xrefs.push(XRef {
            from_va,
            to_va: va,
            ref_type,
            flags: BranchFlags::empty(),
        });
    }

    // Check for fallthrough from the previous instruction
    if let Ok(prev_op) = get_prev_opcode(workspace, va) {
        // Check if the previous instruction falls through to us
        for (target, flags) in prev_op.get_branches() {
            if let Some(to_va) = target {
                if to_va == va {
                    // Check if we already have this xref
                    if !xrefs.iter().any(|x| x.from_va == prev_op.va) {
                        xrefs.push(XRef {
                            from_va: prev_op.va,
                            to_va: va,
                            ref_type: RefType::Code,
                            flags,
                        });
                    }
                }
            }
        }

        // Also check if it's a simple fallthrough
        if prev_op.falls_through() {
            let fallthrough_va = prev_op.va + prev_op.size as u64;
            if fallthrough_va == va && !xrefs.iter().any(|x| x.from_va == prev_op.va) {
                xrefs.push(XRef {
                    from_va: prev_op.va,
                    to_va: va,
                    ref_type: RefType::Code,
                    flags: BranchFlags::FALL,
                });
            }
        }
    }

    xrefs
}

/// Read memory only up to the current section end.
///
/// This is a safe memory read that won't cross section boundaries.
#[must_use]
pub fn read_memory_current_section(
    workspace: &VivWorkspace,
    va: Address,
    size: usize,
) -> VivUtilsResult<Vec<u8>> {
    // Derive the read bounds from the authoritative memory region containing the
    // address (not the segment list), so reads clamp to real mapped extents
    // (roadmap Phase 4 §2.1).
    if let Some(region) = workspace.region_at(va) {
        let offset = (va - region.base) as usize;
        let max_read_len = region.size.saturating_sub(offset);
        let actual_size = std::cmp::min(size, max_read_len);
        return workspace
            .read_memory(va, actual_size)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read memory at {:#x}: {}", va, e),
            });
    }

    Err(VivUtilsError::LocationNotFound { address: va })
}

/// Dump emulator state for debugging.
pub fn dump_emu_state<E: vivisect_rs::emulator::CpuEmulator>(emu: &mut E) -> String {
    let mut output = String::new();

    // Get register values
    let pc = emu.get_pc();
    let sp = emu.get_sp();
    let is_64bit = emu.pointer_size() == 8;

    output.push_str(&format!(
        "
  PC:  {:#010x}
  SP:  {:#010x}
",
        pc, sp
    ));

    // Try to read common registers
    let reg_names = if is_64bit {
        vec![
            "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12",
            "R13", "R14", "R15",
        ]
    } else {
        vec!["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP"]
    };

    for name in reg_names {
        if let Ok(val) = emu.read_register(name) {
            output.push_str(&format!("  {}:  {:#010x}\n", name, val));
        }
    }

    output.push_str(&format!("\nArchitecture: {}\n", emu.architecture()));
    output.push_str(&format!("Pointer size: {} bytes\n", emu.pointer_size()));

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_prev_loc_multibyte_predecessor() {
        // Two adjacent instructions: a 5-byte one at 0x1000 and a 3-byte one at
        // 0x1005. get_prev_loc(0x1005) must resolve to the 5-byte predecessor at
        // 0x1000 — the probe (0x1004) lands in its middle, so an exact-start
        // lookup would drop it (review finding #5).
        let mut ws = VivWorkspace::new();
        ws.add_location(0x1000, 5, LocationType::Op, None);
        ws.add_location(0x1005, 3, LocationType::Op, None);

        let prev = get_prev_loc(&ws, 0x1005).expect("predecessor must be found");
        assert_eq!(prev.va, 0x1000);
        assert_eq!(prev.size, 5);
    }

    #[test]
    fn test_get_prev_loc_no_predecessor() {
        let mut ws = VivWorkspace::new();
        ws.add_location(0x1000, 5, LocationType::Op, None);
        // Nothing precedes the first location.
        assert!(get_prev_loc(&ws, 0x1000).is_err());
    }

    #[test]
    fn test_string_encoding() {
        let ascii = StringEntry {
            va: 0x1000,
            content: "Hello".to_string(),
            encoding: StringEncoding::Ascii,
        };
        assert_eq!(ascii.encoding, StringEncoding::Ascii);

        let unicode = StringEntry {
            va: 0x2000,
            content: "World".to_string(),
            encoding: StringEncoding::Unicode,
        };
        assert_eq!(unicode.encoding, StringEncoding::Unicode);
    }
}
