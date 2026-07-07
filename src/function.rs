//! Function representation with cached properties.

use crate::basic_block::BasicBlock;
use crate::types::Address;
use vivisect_rs::core::VivWorkspace;
use std::cell::RefCell;

/// A function in the binary with cached properties.
///
/// This wrapper provides convenient access to function data with caching
/// for expensive operations like basic block enumeration.
///
/// Note: For mutating operations like `set_name`, use `FunctionMut` instead.
pub struct Function<'a> {
    /// Reference to the workspace.
    pub workspace: &'a VivWorkspace,
    /// Virtual address of the function entry point.
    pub va: Address,
    /// Cached basic blocks.
    basic_blocks_cache: RefCell<Option<Vec<BasicBlock>>>,
    /// Cached function ID.
    id_cache: RefCell<Option<String>>,
    /// Workspace generation at cache time — invalidates when workspace mutates.
    cached_generation: RefCell<u64>,
}

/// A mutable function wrapper for modifying function properties.
pub struct FunctionMut<'a> {
    /// Mutable reference to the workspace.
    pub workspace: &'a mut VivWorkspace,
    /// Virtual address of the function entry point.
    pub va: Address,
}

impl<'a> Function<'a> {
    /// Create a new function wrapper.
    pub fn new(workspace: &'a VivWorkspace, va: Address) -> Self {
        Self {
            workspace,
            va,
            basic_blocks_cache: RefCell::new(None),
            id_cache: RefCell::new(None),
            cached_generation: RefCell::new(0),
        }
    }

    /// Get the basic blocks of this function (cached, auto-invalidates on workspace mutation).
    pub fn basic_blocks(&self) -> Vec<BasicBlock> {
        let current_gen = self.workspace.generation();
        if *self.cached_generation.borrow() == current_gen {
            if let Some(cached) = self.basic_blocks_cache.borrow().as_ref() {
                return cached.clone();
            }
        }

        // Get blocks from workspace
        let mut blocks: Vec<BasicBlock> = self
            .workspace
            .get_function_blocks(self.va)
            .into_iter()
            .map(|b| BasicBlock::new(b.va, b.size, b.func_va))
            .collect();

        // Sort by address
        blocks.sort_by_key(|b| b.va);

        // Cache with generation stamp
        *self.basic_blocks_cache.borrow_mut() = Some(blocks.clone());
        *self.cached_generation.borrow_mut() = current_gen;
        blocks
    }

    /// Get a unique identifier for this function.
    ///
    /// Format: "{md5}:{va}"
    pub fn id(&self) -> String {
        // Check cache
        if let Some(cached) = self.id_cache.borrow().as_ref() {
            return cached.clone();
        }

        // Build ID from first file's MD5 and VA
        let md5 = self
            .workspace
            .get_files()
            .first()
            .and_then(|f| f.md5.clone())
            .unwrap_or_else(|| "unknown".to_string());

        let id = format!("{}:{:#x}", md5, self.va);

        // Cache
        *self.id_cache.borrow_mut() = Some(id.clone());
        id
    }

    /// Get the function name.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        self.workspace.get_name(self.va).map(|s| s.to_string())
    }

    /// Get function metadata.
    #[must_use]
    pub fn meta(&self) -> Option<&vivisect_rs::core::workspace::FunctionMeta> {
        self.workspace.get_function(self.va)
    }

    /// Get the total size of the function (sum of all block sizes).
    pub fn size(&self) -> usize {
        self.basic_blocks().iter().map(|b| b.size).sum()
    }

    /// Get the number of basic blocks.
    pub fn block_count(&self) -> usize {
        self.basic_blocks().len()
    }

    /// Check if an address is within this function.
    pub fn contains(&self, addr: Address) -> bool {
        self.basic_blocks().iter().any(|b| b.contains(addr))
    }

    /// Clear all caches.
    pub fn clear_cache(&self) {
        *self.basic_blocks_cache.borrow_mut() = None;
        *self.id_cache.borrow_mut() = None;
    }
}

impl<'a> std::fmt::Debug for Function<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Function")
            .field("va", &format_args!("{:#x}", self.va))
            .field("name", &self.name())
            .finish()
    }
}

impl<'a> std::fmt::Display for Function<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Function(va: {:#x})", self.va)
    }
}

impl<'a> FunctionMut<'a> {
    /// Create a new mutable function wrapper.
    pub fn new(workspace: &'a mut VivWorkspace, va: Address) -> Self {
        Self { workspace, va }
    }

    /// Get the function name.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        self.workspace.get_name(self.va).map(|s| s.to_string())
    }

    /// Set the function name.
    pub fn set_name(&mut self, name: &str) {
        self.workspace.set_function_name(self.va, name);
    }

    /// Get function metadata.
    #[must_use]
    pub fn meta(&self) -> Option<&vivisect_rs::core::workspace::FunctionMeta> {
        self.workspace.get_function(self.va)
    }

    /// Get mutable function metadata.
    #[must_use]
    pub fn meta_mut(&mut self) -> Option<&mut vivisect_rs::core::workspace::FunctionMeta> {
        self.workspace.get_function_mut(self.va)
    }

    /// Get the basic blocks (not cached, reads directly from workspace).
    pub fn basic_blocks(&self) -> Vec<BasicBlock> {
        self.workspace
            .get_function_blocks(self.va)
            .into_iter()
            .map(|b| BasicBlock::new(b.va, b.size, b.func_va))
            .collect()
    }

    /// Get the total size of the function.
    pub fn size(&self) -> usize {
        self.basic_blocks().iter().map(|b| b.size).sum()
    }

    /// Check if an address is within this function.
    pub fn contains(&self, addr: Address) -> bool {
        self.basic_blocks().iter().any(|b| b.contains(addr))
    }
}

/// Convenience function to set a function name on a workspace.
pub fn set_function_name(workspace: &mut VivWorkspace, va: Address, name: &str) {
    workspace.set_function_name(va, name);
}

/// Get function name from workspace.
#[must_use]
pub fn get_function_name(workspace: &VivWorkspace, va: Address) -> Option<String> {
    workspace.get_name(va).map(|s| s.to_string())
}

/// Get function calling convention from workspace.
#[must_use]
pub fn get_function_calling_convention(workspace: &VivWorkspace, va: Address) -> Option<String> {
    workspace
        .get_function(va)
        .and_then(|f| f.calling_convention.clone())
}

/// Get function arguments from workspace.
pub fn get_function_args(workspace: &VivWorkspace, va: Address) -> Vec<(String, String)> {
    workspace
        .get_function(va)
        .map(|f| f.args.clone())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Basic tests that don't require a workspace
    #[test]
    fn test_function_mut_struct() {
        // This test just verifies the struct layout compiles correctly
        // Real tests would require a workspace mock
    }
}
