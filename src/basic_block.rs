//! Basic block representation.

use crate::types::Address;
use std::cell::RefCell;
use vivisect_rs::core::VivWorkspace;
use vivisect_rs::envi::Opcode;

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

        // Decode via the workspace's authoritative decoder (review finding #7):
        // it selects the architecture (rejecting unsupported archs) and tolerates
        // a region boundary, so vivutils no longer instantiates its own
        // X86Disassembler or picks a mode here.
        if !workspace.architecture().is_analysis_supported() {
            tracing::warn!(
                "Unsupported architecture {:?} for block {:#x}",
                workspace.architecture(),
                self.va
            );
            return Vec::new();
        }

        // Parse instructions
        let mut instructions = Vec::new();
        let mut current_va = self.va;

        while current_va < self.end() {
            match workspace.parse_opcode(current_va) {
                Ok(op) => {
                    let sz = op.size as u64;
                    if sz == 0 {
                        break; // guard against a zero-length decode
                    }
                    current_va += sz;
                    instructions.push(op);
                    // If the instruction extends past the block boundary, stop.
                    if current_va > self.end() {
                        break;
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "Decode error at {:#x} in block {:#x} (size {}): {:?}",
                        current_va,
                        self.va,
                        self.size,
                        e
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
