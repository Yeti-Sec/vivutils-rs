//! Basic block representation.

use crate::types::Address;
use vivisect_rs::core::VivWorkspace;
use vivisect_rs::envi::archs::{X86Disassembler, X86Mode};
use vivisect_rs::envi::Opcode;
use vivisect_rs::Architecture;
use std::cell::RefCell;

/// A basic block in the control flow graph.
#[derive(Debug, Clone)]
pub struct BasicBlock {
    /// Virtual address of the block start.
    pub va: Address,
    /// Size of the block in bytes.
    pub size: usize,
    /// Function virtual address this block belongs to.
    pub func_va: Address,
    /// Cached instructions (lazily populated).
    instructions_cache: RefCell<Option<Vec<Opcode>>>,
}

impl BasicBlock {
    /// Create a new basic block.
    pub fn new(va: Address, size: usize, func_va: Address) -> Self {
        Self {
            va,
            size,
            func_va,
            instructions_cache: RefCell::new(None),
        }
    }

    /// Get the end address of the block (exclusive).
    pub fn end(&self) -> Address {
        self.va + self.size as u64
    }

    /// Check if an address is within this block.
    pub fn contains(&self, addr: Address) -> bool {
        addr >= self.va && addr < self.end()
    }

    /// Get the instructions in this block.
    ///
    /// Instructions are cached after the first call.
    pub fn instructions(&self, workspace: &VivWorkspace) -> Vec<Opcode> {
        // Check cache first
        if let Some(cached) = self.instructions_cache.borrow().as_ref() {
            return cached.clone();
        }

        // Create disassembler based on architecture
        let disasm = match workspace.architecture() {
            Architecture::I386 => X86Disassembler::new(X86Mode::Mode32),
            Architecture::Amd64 => X86Disassembler::new(X86Mode::Mode64),
            arch => {
                tracing::warn!("Unsupported architecture {:?} for block {:#x}", arch, self.va);
                return Vec::new();
            }
        };

        // Parse instructions
        let mut instructions = Vec::new();
        let mut current_va = self.va;

        while current_va < self.end() {
            // Always read 16 bytes for the disassembler (x86 max instruction = 15 bytes).
            // Block boundaries limit how many instructions we decode, not how many bytes
            // we feed the decoder. A block of size 1 might sit at the start of a multi-byte
            // instruction, and the disassembler needs the full byte sequence to decode it.
            // Try reading 16 bytes first; fall back to smaller reads near
            // the end of a mapped memory region.
            let bytes = match workspace.read_memory(current_va, 16) {
                Ok(b) => b,
                Err(_) => {
                    // Try reading just the remaining block bytes as a fallback
                    let remaining = (self.end() - current_va) as usize;
                    match workspace.read_memory(current_va, remaining.max(1)) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!(
                                "Memory read error at {:#x} in block {:#x} (size {}): {:?}",
                                current_va, self.va, self.size, e
                            );
                            break;
                        }
                    }
                }
            };

            match disasm.disassemble(&bytes, current_va) {
                Ok(op) => {
                    current_va += op.size as u64;
                    instructions.push(op);
                    // If instruction extends past block boundary, stop here.
                    if current_va > self.end() {
                        break;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "Disasm error at {:#x} in block {:#x} (size {}): {:?}",
                        current_va, self.va, self.size, e
                    );
                    break;
                }
            }
        }

        // Cache the result
        *self.instructions_cache.borrow_mut() = Some(instructions.clone());
        instructions
    }

    /// Get the instruction count (without parsing).
    ///
    /// This is an estimate based on average instruction size.
    pub fn estimated_instruction_count(&self) -> usize {
        // Assume average instruction size of 3 bytes for x86
        self.size / 3
    }

    /// Clear the instruction cache.
    pub fn clear_cache(&self) {
        *self.instructions_cache.borrow_mut() = None;
    }
}

impl std::fmt::Display for BasicBlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "BasicBlock(va: {:#x}, size: {:#x}, func: {:#x})",
            self.va, self.size, self.func_va
        )
    }
}

impl PartialEq for BasicBlock {
    fn eq(&self, other: &Self) -> bool {
        self.va == other.va && self.size == other.size && self.func_va == other.func_va
    }
}

impl Eq for BasicBlock {}

impl std::hash::Hash for BasicBlock {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.va.hash(state);
    }
}

impl PartialOrd for BasicBlock {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BasicBlock {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.va.cmp(&other.va)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_block_contains() {
        let bb = BasicBlock::new(0x1000, 0x20, 0x1000);
        assert!(bb.contains(0x1000));
        assert!(bb.contains(0x1010));
        assert!(bb.contains(0x101F));
        assert!(!bb.contains(0x1020));
        assert!(!bb.contains(0x0FFF));
    }

    #[test]
    fn test_basic_block_end() {
        let bb = BasicBlock::new(0x1000, 0x20, 0x1000);
        assert_eq!(bb.end(), 0x1020);
    }

    #[test]
    fn test_basic_block_ordering() {
        let bb1 = BasicBlock::new(0x1000, 0x20, 0x1000);
        let bb2 = BasicBlock::new(0x1020, 0x10, 0x1000);
        assert!(bb1 < bb2);
    }
}
