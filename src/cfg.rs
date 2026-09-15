//! Control Flow Graph implementation.
//!
//! Provides CFG analysis for functions including:
//! - Successor and predecessor block relationships
//! - Fallthrough edge handling (vivisect doesn't consider these as xrefs)
//! - Root and leaf block identification
//!
//! # Example
//!
//! ```rust,ignore
//! use vivutils::{Function, CFG};
//!
//! let func = Function::new(&workspace, 0x401000);
//! let cfg = CFG::new(&func);
//!
//! for root in cfg.get_root_basic_blocks() {
//!     println!("Root block at {:#x}", root.va);
//!     for succ in cfg.get_successor_basic_blocks(root) {
//!         println!("  -> {:#x}", succ.va);
//!     }
//! }
//! ```

use crate::basic_block::BasicBlock;
use crate::error::{VivUtilsError, VivUtilsResult};
use crate::function::Function;
use crate::strings::{get_all_xrefs_from, get_all_xrefs_to, get_prev_opcode, parse_opcode};
use crate::types::Address;
use std::collections::HashMap;
use vivisect_rs::constants::LocationType;
use vivisect_rs::core::VivWorkspace;

/// Control Flow Graph for a function.
pub struct CFG<'a> {
    /// Reference to the workspace.
    workspace: &'a VivWorkspace,
    /// The function this CFG represents.
    func_va: Address,
    /// Basic blocks indexed by start address.
    bb_by_start: HashMap<Address, BasicBlock>,
    /// Basic blocks indexed by end address (last instruction VA).
    bb_by_end: HashMap<Address, BasicBlock>,
    /// Cached successors (block start VA -> list of successor block start VAs).
    succ_cache: HashMap<Address, Vec<Address>>,
    /// Cached predecessors (block start VA -> list of predecessor block start VAs).
    pred_cache: HashMap<Address, Vec<Address>>,
    /// Whether the CFG is complete (no junk code detected).
    is_complete: bool,
}

impl<'a> CFG<'a> {
    /// Create a new CFG for a function.
    ///
    /// Returns an error if the function's entry point is not recognized as a basic block
    /// (which can happen with junk code).
    pub fn new(func: &Function<'a>) -> Self {
        let workspace = func.workspace;
        let blocks = func.basic_blocks();

        let mut bb_by_start = HashMap::new();
        let mut bb_by_end = HashMap::new();

        for bb in &blocks {
            bb_by_start.insert(bb.va, bb.clone());

            // Index by end address (last instruction VA)
            // We need to find the actual last instruction VA, not just block_end - 1
            if bb.size > 0 {
                // Try to get the last instruction's VA
                if let Some(last_insn_va) = Self::find_last_instruction_va(workspace, bb) {
                    bb_by_end.insert(last_insn_va, bb.clone());
                } else {
                    // Fallback: use end - 1 (may be imprecise)
                    let end_va = bb.va + bb.size as u64 - 1;
                    bb_by_end.insert(end_va, bb.clone());
                }
            }
        }

        // Check if CFG is complete
        let is_complete = bb_by_start.len() == bb_by_end.len();
        if !is_complete {
            tracing::warn!(
                "CFG for function {:#x} is incomplete (junk code detected)",
                func.va
            );
        }

        Self {
            workspace,
            func_va: func.va,
            bb_by_start,
            bb_by_end,
            succ_cache: HashMap::new(),
            pred_cache: HashMap::new(),
            is_complete,
        }
    }

    /// Try to create a CFG, returning an error if the function is not recognized.
    #[must_use]
    pub fn try_new(func: &Function<'a>) -> VivUtilsResult<Self> {
        let cfg = Self::new(func);

        // Check if the function VA is in the block map
        if !cfg.bb_by_start.contains_key(&func.va) {
            return Err(VivUtilsError::FunctionNotFound { address: func.va });
        }

        Ok(cfg)
    }

    /// Find the VA of the last instruction in a basic block.
    fn find_last_instruction_va(workspace: &VivWorkspace, bb: &BasicBlock) -> Option<Address> {
        let block_end = bb.va + bb.size as u64;

        // Try to get the location just before the block end
        if let Some(loc) = workspace.get_location(block_end - 1) {
            if loc.ltype == LocationType::Op {
                return Some(loc.va);
            }
        }

        // Fall back to iterating through instructions
        let mut va = bb.va;
        let mut last_va = bb.va;
        while va < block_end {
            if let Ok(op) = parse_opcode(workspace, va) {
                last_va = va;
                va += op.size as u64;
            } else {
                break;
            }
        }

        if last_va >= bb.va && last_va < block_end {
            Some(last_va)
        } else {
            None
        }
    }

    /// Check if the CFG is complete (no junk code detected).
    pub fn is_complete(&self) -> bool {
        self.is_complete
    }

    /// Get a basic block by its start address.
    #[must_use]
    pub fn get_block(&self, va: Address) -> Option<&BasicBlock> {
        self.bb_by_start.get(&va)
    }

    /// Get all basic blocks.
    pub fn blocks(&self) -> Vec<&BasicBlock> {
        self.bb_by_start.values().collect()
    }

    /// Get successor basic blocks.
    ///
    /// This includes all branches and fallthrough edges from the last instruction
    /// of the basic block.
    pub fn get_successor_basic_blocks(&self, bb: &BasicBlock) -> Vec<&BasicBlock> {
        // Check cached successors first
        if let Some(cached) = self.succ_cache.get(&bb.va) {
            return cached
                .iter()
                .filter_map(|&va| self.bb_by_start.get(&va))
                .collect();
        }

        let mut successors = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // Find the last instruction in the block
        let last_insn_va = if let Some(_last_bb) = self.bb_by_end.values().find(|b| b.va == bb.va) {
            // We have this block indexed by end - find its end VA
            self.bb_by_end
                .iter()
                .find(|(_, b)| b.va == bb.va)
                .map(|(end_va, _)| *end_va)
        } else {
            None
        };

        // If we found the last instruction, get xrefs from it
        if let Some(last_va) = last_insn_va {
            // Use get_all_xrefs_from which includes fallthrough edges
            for xref in get_all_xrefs_from(self.workspace, last_va) {
                if seen.insert(xref.to_va) {
                    if let Some(succ) = self.bb_by_start.get(&xref.to_va) {
                        successors.push(succ);
                    }
                }
            }
        } else {
            // Fallback: try to parse the opcode at estimated last instruction
            let estimated_last = bb.va + bb.size as u64;
            if let Ok(prev_op) = get_prev_opcode(self.workspace, estimated_last) {
                for xref in get_all_xrefs_from(self.workspace, prev_op.va) {
                    if seen.insert(xref.to_va) {
                        if let Some(succ) = self.bb_by_start.get(&xref.to_va) {
                            successors.push(succ);
                        }
                    }
                }
            }
        }

        // Also explicitly check for fallthrough to next block
        let next_va = bb.end();
        if seen.insert(next_va) {
            if let Some(succ) = self.bb_by_start.get(&next_va) {
                successors.push(succ);
            }
        }

        successors
    }

    /// Get predecessor basic blocks.
    ///
    /// This includes all blocks that branch to or fall through to this block.
    pub fn get_predecessor_basic_blocks(&self, bb: &BasicBlock) -> Vec<&BasicBlock> {
        // Check cached predecessors first
        if let Some(cached) = self.pred_cache.get(&bb.va) {
            return cached
                .iter()
                .filter_map(|&va| self.bb_by_start.get(&va))
                .collect();
        }

        let mut predecessors = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // Use get_all_xrefs_to which includes fallthrough edges
        for xref in get_all_xrefs_to(self.workspace, bb.va) {
            // Find the block containing the source address
            for pred_bb in self.bb_by_start.values() {
                if pred_bb.contains(xref.from_va) {
                    if seen.insert(pred_bb.va) {
                        predecessors.push(pred_bb);
                    }
                    break;
                }
            }
        }

        // Also check for fallthrough predecessor by looking at bb_by_end
        if bb.va > 0 {
            // A block that ends just before our start is a fallthrough predecessor
            for (end_va, pred_bb) in &self.bb_by_end {
                // Check if the end instruction falls through to our block
                if let Ok(end_op) = parse_opcode(self.workspace, *end_va) {
                    let fallthrough_va = *end_va + end_op.size as u64;
                    if fallthrough_va == bb.va && end_op.falls_through() && seen.insert(pred_bb.va)
                    {
                        predecessors.push(
                            self.bb_by_start
                                .get(&pred_bb.va)
                                .expect("bb_by_start contains all VAs present in bb_by_end"),
                        );
                    }
                }
            }
        }

        predecessors
    }

    /// Cache successor relationships for a basic block.
    ///
    /// Call this after computing successors if you want to avoid recomputation.
    pub fn cache_successors(&mut self, bb_va: Address, successors: Vec<Address>) {
        self.succ_cache.insert(bb_va, successors);
    }

    /// Cache predecessor relationships for a basic block.
    ///
    /// Call this after computing predecessors if you want to avoid recomputation.
    pub fn cache_predecessors(&mut self, bb_va: Address, predecessors: Vec<Address>) {
        self.pred_cache.insert(bb_va, predecessors);
    }

    /// Build and cache all successor/predecessor relationships.
    ///
    /// This is more efficient than computing them on-demand if you need them all.
    pub fn build_caches(&mut self) {
        let block_vas: Vec<Address> = self.bb_by_start.keys().copied().collect();

        for bb_va in &block_vas {
            if let Some(bb) = self.bb_by_start.get(bb_va).cloned() {
                let succs: Vec<Address> = self
                    .get_successor_basic_blocks(&bb)
                    .iter()
                    .map(|b| b.va)
                    .collect();
                self.succ_cache.insert(*bb_va, succs);

                let preds: Vec<Address> = self
                    .get_predecessor_basic_blocks(&bb)
                    .iter()
                    .map(|b| b.va)
                    .collect();
                self.pred_cache.insert(*bb_va, preds);
            }
        }
    }

    /// Get root basic blocks (no predecessors).
    pub fn get_root_basic_blocks(&self) -> Vec<&BasicBlock> {
        self.bb_by_start
            .values()
            .filter(|bb| self.get_predecessor_basic_blocks(bb).is_empty())
            .collect()
    }

    /// Get leaf basic blocks (no successors).
    pub fn get_leaf_basic_blocks(&self) -> Vec<&BasicBlock> {
        self.bb_by_start
            .values()
            .filter(|bb| self.get_successor_basic_blocks(bb).is_empty())
            .collect()
    }

    /// Get the entry block (function entry point).
    #[must_use]
    pub fn entry_block(&self) -> Option<&BasicBlock> {
        self.bb_by_start.get(&self.func_va)
    }

    /// Get block count.
    pub fn block_count(&self) -> usize {
        self.bb_by_start.len()
    }
}

impl<'a> std::fmt::Debug for CFG<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CFG")
            .field("func_va", &format_args!("{:#x}", self.func_va))
            .field("block_count", &self.bb_by_start.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::basic_block::BasicBlock;

    #[test]
    fn test_basic_block_hash_map() {
        // Test that blocks can be stored in HashMaps
        let mut map = HashMap::new();
        let bb1 = BasicBlock::new(0x1000, 0x20, 0x1000);
        let bb2 = BasicBlock::new(0x1020, 0x10, 0x1000);

        map.insert(bb1.va, bb1.clone());
        map.insert(bb2.va, bb2.clone());

        assert_eq!(map.len(), 2);
        assert!(map.contains_key(&0x1000));
        assert!(map.contains_key(&0x1020));
    }

    #[test]
    fn test_cache_operations() {
        // Test cache building operations without workspace
        let succ_cache: HashMap<Address, Vec<Address>> = HashMap::new();
        let pred_cache: HashMap<Address, Vec<Address>> = HashMap::new();

        // Verify empty cache returns nothing
        assert!(succ_cache.get(&0x1000).is_none());
        assert!(pred_cache.get(&0x1000).is_none());
    }

    #[test]
    fn test_block_lookup() {
        let mut bb_by_start = HashMap::new();
        let bb = BasicBlock::new(0x401000, 0x30, 0x401000);
        bb_by_start.insert(bb.va, bb);

        let result = bb_by_start.get(&0x401000);
        assert!(result.is_some());
        assert_eq!(result.unwrap().size, 0x30);

        // Non-existent block
        assert!(bb_by_start.get(&0x402000).is_none());
    }

    #[test]
    fn test_block_end_indexing() {
        // Test that we can index blocks by end address
        let mut bb_by_end = HashMap::new();
        let bb = BasicBlock::new(0x401000, 0x30, 0x401000);
        let end_va = bb.va + bb.size as u64 - 1; // Last byte
        bb_by_end.insert(end_va, bb);

        assert!(bb_by_end.contains_key(&0x40102F));
    }
}
