//! Instruction to function index using interval trees.

use crate::error::{VivUtilsError, VivUtilsResult};
use crate::function::Function;
use crate::types::Address;
use intervaltree::IntervalTree;
use vivisect_rs::core::VivWorkspace;

/// Index from virtual address to containing function VA.
///
/// Uses an interval tree for efficient O(log n) lookups.
pub struct InstructionFunctionIndex {
    /// Interval tree mapping address ranges to function VAs.
    index: IntervalTree<u64, u64>,
}

impl InstructionFunctionIndex {
    /// Create a new index from a workspace.
    pub fn new(workspace: &VivWorkspace) -> Self {
        let mut intervals = Vec::new();

        for func_va in workspace.get_functions() {
            let func = Function::new(workspace, func_va);
            for bb in func.basic_blocks() {
                if bb.size > 0 {
                    intervals.push((bb.va..bb.end(), func_va));
                }
            }
        }

        Self {
            index: intervals.into_iter().collect(),
        }
    }

    /// Create a new index from pre-computed function/block data.
    ///
    /// Each entry is `(func_va, blocks)` where blocks are `(block_va, block_size)`.
    /// This constructor is backend-agnostic — no workspace reference needed.
    pub fn from_blocks(functions: &[(u64, Vec<(u64, usize)>)]) -> Self {
        let mut intervals = Vec::new();
        for (func_va, blocks) in functions {
            for &(block_va, block_size) in blocks {
                if block_size > 0 {
                    intervals.push((block_va..block_va + block_size as u64, *func_va));
                }
            }
        }
        Self {
            index: intervals.into_iter().collect(),
        }
    }

    /// Look up the function containing the given address.
    pub fn get(&self, va: Address) -> VivUtilsResult<Address> {
        let results: Vec<_> = self.index.query_point(va).collect();
        if let Some(entry) = results.first() {
            Ok(entry.value)
        } else {
            Err(VivUtilsError::FunctionNotFound { address: va })
        }
    }

    /// Check if an address is in any function.
    pub fn contains(&self, va: Address) -> bool {
        self.index.query_point(va).next().is_some()
    }

    /// Get all functions that an address range overlaps with.
    pub fn query_range(&self, start: Address, end: Address) -> Vec<Address> {
        self.index
            .query(start..end)
            .map(|entry| entry.value)
            .collect()
    }
}

impl std::ops::Index<Address> for InstructionFunctionIndex {
    type Output = Address;

    fn index(&self, va: Address) -> &Self::Output {
        // This is a bit awkward due to the output type requirement
        // In practice, use the get() method instead
        panic!("Use get() method instead of indexing for proper error handling");
    }
}

/// Builder for InstructionFunctionIndex with custom configuration.
pub struct InstructionFunctionIndexBuilder<'a> {
    workspace: &'a VivWorkspace,
    function_filter: Option<Box<dyn Fn(Address) -> bool>>,
}

impl<'a> InstructionFunctionIndexBuilder<'a> {
    /// Create a new builder.
    pub fn new(workspace: &'a VivWorkspace) -> Self {
        Self {
            workspace,
            function_filter: None,
        }
    }

    /// Set a filter for which functions to include.
    pub fn filter<F: Fn(Address) -> bool + 'static>(mut self, filter: F) -> Self {
        self.function_filter = Some(Box::new(filter));
        self
    }

    /// Build the index.
    pub fn build(self) -> InstructionFunctionIndex {
        let mut intervals = Vec::new();

        for func_va in self.workspace.get_functions() {
            // Apply filter if set
            if let Some(ref filter) = self.function_filter {
                if !filter(func_va) {
                    continue;
                }
            }

            let func = Function::new(self.workspace, func_va);
            for bb in func.basic_blocks() {
                if bb.size > 0 {
                    intervals.push((bb.va..bb.end(), func_va));
                }
            }
        }

        InstructionFunctionIndex {
            index: intervals.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use intervaltree::IntervalTree;

    /// Helper to build an InstructionFunctionIndex from raw interval data,
    /// bypassing the workspace requirement for unit testing.
    fn build_index(intervals: Vec<(std::ops::Range<u64>, u64)>) -> InstructionFunctionIndex {
        InstructionFunctionIndex {
            index: intervals.into_iter().collect(),
        }
    }

    #[test]
    fn test_empty_index_get_returns_error() {
        let idx = build_index(vec![]);
        let result = idx.get(0x401000);
        assert!(result.is_err());
        match result.unwrap_err() {
            VivUtilsError::FunctionNotFound { address } => {
                assert_eq!(address, 0x401000);
            }
            _ => panic!("Expected FunctionNotFound error"),
        }
    }

    #[test]
    fn test_empty_index_contains_returns_false() {
        let idx = build_index(vec![]);
        assert!(!idx.contains(0x401000));
    }

    #[test]
    fn test_empty_index_query_range_returns_empty() {
        let idx = build_index(vec![]);
        let results = idx.query_range(0x401000, 0x402000);
        assert!(results.is_empty());
    }

    #[test]
    fn test_single_function_get_start() {
        // Function at 0x401000 with a basic block from 0x401000..0x401020
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        assert_eq!(idx.get(0x401000).unwrap(), 0x401000);
    }

    #[test]
    fn test_single_function_get_middle() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        assert_eq!(idx.get(0x401010).unwrap(), 0x401000);
    }

    #[test]
    fn test_single_function_get_last_byte() {
        // The interval is [0x401000, 0x401020), so 0x40101F is the last valid address
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        assert_eq!(idx.get(0x40101F).unwrap(), 0x401000);
    }

    #[test]
    fn test_single_function_get_past_end() {
        // 0x401020 is the exclusive end, should not be found
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        assert!(idx.get(0x401020).is_err());
    }

    #[test]
    fn test_single_function_get_before_start() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        assert!(idx.get(0x400FFF).is_err());
    }

    #[test]
    fn test_contains_in_range() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        assert!(idx.contains(0x401000));
        assert!(idx.contains(0x401010));
        assert!(idx.contains(0x40101F));
    }

    #[test]
    fn test_contains_out_of_range() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        assert!(!idx.contains(0x400FFF));
        assert!(!idx.contains(0x401020));
        assert!(!idx.contains(0x500000));
    }

    #[test]
    fn test_multiple_functions_disjoint() {
        // Two separate functions
        let idx = build_index(vec![
            (0x401000..0x401020, 0x401000),
            (0x402000..0x402050, 0x402000),
        ]);
        assert_eq!(idx.get(0x401010).unwrap(), 0x401000);
        assert_eq!(idx.get(0x402030).unwrap(), 0x402000);
        // Gap between functions
        assert!(idx.get(0x401500).is_err());
    }

    #[test]
    fn test_function_with_multiple_basic_blocks() {
        // One function with two non-contiguous basic blocks
        let func_va = 0x401000;
        let idx = build_index(vec![
            (0x401000..0x401010, func_va),
            (0x401020..0x401040, func_va),
        ]);
        assert_eq!(idx.get(0x401005).unwrap(), func_va);
        assert_eq!(idx.get(0x401030).unwrap(), func_va);
        // Gap between basic blocks should not be found
        assert!(idx.get(0x401015).is_err());
    }

    #[test]
    fn test_query_range_single_function() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        let results = idx.query_range(0x401000, 0x401020);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], 0x401000);
    }

    #[test]
    fn test_query_range_multiple_functions() {
        let idx = build_index(vec![
            (0x401000..0x401020, 0x401000),
            (0x401020..0x401040, 0x402000),
            (0x403000..0x403010, 0x403000),
        ]);
        // Query range that spans the first two
        let mut results = idx.query_range(0x401000, 0x401040);
        results.sort();
        assert_eq!(results.len(), 2);
        assert!(results.contains(&0x401000));
        assert!(results.contains(&0x402000));
    }

    #[test]
    fn test_query_range_no_overlap() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        let results = idx.query_range(0x500000, 0x600000);
        assert!(results.is_empty());
    }

    #[test]
    fn test_query_range_partial_overlap() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        // Range partially overlaps: query starts before the interval ends
        let results = idx.query_range(0x401010, 0x402000);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], 0x401000);
    }

    #[test]
    fn test_index_trait_panics() {
        let idx = build_index(vec![(0x401000..0x401020, 0x401000)]);
        let result = std::panic::catch_unwind(|| {
            let _ = idx[0x401000];
        });
        assert!(result.is_err(), "Index operator should panic");
    }

    #[test]
    fn test_many_functions() {
        // Build an index with 100 functions
        let intervals: Vec<_> = (0..100u64)
            .map(|i| {
                let base = 0x400000 + i * 0x1000;
                (base..base + 0x100, base)
            })
            .collect();
        let idx = build_index(intervals);

        // Query each function
        for i in 0..100u64 {
            let base = 0x400000 + i * 0x1000;
            assert_eq!(idx.get(base).unwrap(), base);
            assert_eq!(idx.get(base + 0x80).unwrap(), base);
            assert!(idx.get(base + 0x100).is_err()); // past end
        }
    }

    #[test]
    fn test_adjacent_functions() {
        // Two functions where one ends exactly where the next begins
        let idx = build_index(vec![
            (0x401000..0x401020, 0x401000),
            (0x401020..0x401040, 0x401020),
        ]);
        assert_eq!(idx.get(0x40101F).unwrap(), 0x401000);
        assert_eq!(idx.get(0x401020).unwrap(), 0x401020);
    }
}
