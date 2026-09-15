//! # vivutils
//!
//! Rust utilities for binary analysis, inspired by Python viv-utils.
//!
//! This crate provides higher-level abstractions and utilities for working
//! with the vivisect-rs binary analysis framework.
//!
//! ## Features
//!
//! - **Function/BasicBlock wrappers** - Cached property access for functions and blocks
//! - **CFG (Control Flow Graph)** - Successor/predecessor iteration
//! - **InstructionFunctionIndex** - Fast VA to function lookup using interval trees
//! - **Emulator drivers** - Strategy pattern for controlling emulation
//! - **String utilities** - Extract ASCII/Unicode strings
//! - **Hexdump** - Memory visualization
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use vivutils::{Function, CFG};
//! use vivisect_rs::core::VivWorkspace;
//!
//! fn analyze_function(workspace: &VivWorkspace, func_va: u64) {
//!     let func = Function::new(workspace, func_va);
//!     println!("Function at {:#x} has {} basic blocks", func.va, func.basic_blocks().len());
//!
//!     let cfg = CFG::new(&func);
//!     for root in cfg.get_root_basic_blocks() {
//!         println!("Root block: {:#x}", root.va);
//!     }
//! }
//! ```

#![warn(missing_docs)]

pub mod basic_block;
pub mod cfg;
pub mod debugger;
pub mod emulator;
pub mod error;
pub mod flirt;
pub mod function;
pub mod hexdump;
pub mod index;
pub mod strings;
pub mod types;
pub mod workspace;

// Re-exports for convenience
pub use basic_block::BasicBlock;
pub use cfg::CFG;
pub use debugger::Debugger;
pub use error::{VivUtilsError, VivUtilsResult};
pub use function::{
    get_function_args, get_function_calling_convention, get_function_name, set_function_name,
    Function, FunctionMut,
};
pub use hexdump::Hexdump;
pub use index::InstructionFunctionIndex;
pub use strings::{
    dump_emu_state, get_all_xrefs_from, get_all_xrefs_to, get_function_constants, get_prev_loc,
    get_prev_opcode, get_strings, is_valid_address, parse_opcode, read_memory_current_section,
    read_string, read_unicode_string, Location, StringEncoding, StringEntry, XRef,
};
pub use types::{
    Address, ArgName, ArgType, BranchFlags, DataType, FunctionApi, FunctionArg, FunctionName,
    MemoryPermissions, ReturnName, ReturnType, SymbolName,
};
pub use workspace::{
    check_workspace_version, compute_md5, get_workspace_first_meta, get_workspace_sample_md5,
    get_workspace_version, set_workspace_version, MemoryMap, ShellcodeConfig, VersionCheck,
    WorkspaceConfig, WorkspaceExt, WorkspaceMeta, WorkspaceMutExt, SHELLCODE_BASE,
    VIVUTILS_VERSION,
};

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
