//! Error types for vivutils.

use thiserror::Error;

/// Result type for vivutils operations.
pub type VivUtilsResult<T> = Result<T, VivUtilsError>;

/// Errors that can occur in vivutils operations.
#[derive(Debug, Error)]
pub enum VivUtilsError {
    /// Function not found at the given address.
    #[error("Function not found at address {address:#x}")]
    FunctionNotFound {
        /// The address that was queried.
        address: u64,
    },

    /// Basic block not found.
    #[error("Basic block not found at address {address:#x}")]
    BasicBlockNotFound {
        /// The address that was queried.
        address: u64,
    },

    /// Invalid instruction at address.
    #[error("Invalid instruction at address {address:#x}")]
    InvalidInstruction {
        /// The address with the invalid instruction.
        address: u64,
    },

    /// Location not found.
    #[error("Location not found at address {address:#x}")]
    LocationNotFound {
        /// The address that was queried.
        address: u64,
    },

    /// Emulation stopped.
    #[error("Emulation stopped: {reason}")]
    EmulationStopped {
        /// Reason for stopping.
        reason: String,
    },

    /// Breakpoint hit during emulation.
    #[error("Breakpoint hit at address {address:#x}")]
    BreakpointHit {
        /// Address where breakpoint was hit.
        address: u64,
        /// Optional reason for the breakpoint.
        reason: Option<String>,
    },

    /// Maximum instruction count reached.
    #[error("Maximum instruction count {count} reached")]
    MaxInstructionCount {
        /// The count that was reached.
        count: usize,
    },

    /// Maximum hit count reached for an address.
    #[error("Maximum hit count {count} reached at address {address:#x}")]
    MaxHitCount {
        /// The address that was hit too many times.
        address: u64,
        /// The count that was reached.
        count: usize,
    },

    /// Wrapped vivisect error.
    #[error("Vivisect error: {0}")]
    Vivisect(#[from] rust_vivisect::VivError),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Other error.
    #[error("{message}")]
    Other {
        /// Error message.
        message: String,
    },
}
