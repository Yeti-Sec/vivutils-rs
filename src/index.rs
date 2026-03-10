//! Instruction to function index using interval trees.

use crate::error::{VivUtilsError, VivUtilsResult};
use crate::function::Function;
use crate::types::Address;
use intervaltree::IntervalTree;
use rust_vivisect::core::VivWorkspace;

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

    // Note: Tests would require a real workspace instance
}
