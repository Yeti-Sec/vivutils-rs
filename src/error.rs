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

    /// An unrecognized calling-convention name. Never silently substituted with
    /// a default ABI (review findings #2/#8).
    #[error("unknown calling convention: {name:?}")]
    UnknownCallingConvention {
        /// The unrecognized convention name.
        name: String,
    },

    /// Wrapped vivisect error.
    #[error("Vivisect error: {0}")]
    Vivisect(#[from] vivisect_rs::VivError),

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_function_not_found_display() {
        let err = VivUtilsError::FunctionNotFound { address: 0x401000 };
        assert_eq!(format!("{}", err), "Function not found at address 0x401000");
    }

    #[test]
    fn test_basic_block_not_found_display() {
        let err = VivUtilsError::BasicBlockNotFound { address: 0xDEAD };
        assert_eq!(
            format!("{}", err),
            "Basic block not found at address 0xdead"
        );
    }

    #[test]
    fn test_invalid_instruction_display() {
        let err = VivUtilsError::InvalidInstruction { address: 0x1234 };
        assert_eq!(format!("{}", err), "Invalid instruction at address 0x1234");
    }

    #[test]
    fn test_location_not_found_display() {
        let err = VivUtilsError::LocationNotFound { address: 0xFF00 };
        assert_eq!(format!("{}", err), "Location not found at address 0xff00");
    }

    #[test]
    fn test_emulation_stopped_display() {
        let err = VivUtilsError::EmulationStopped {
            reason: "max iterations".to_string(),
        };
        assert_eq!(format!("{}", err), "Emulation stopped: max iterations");
    }

    #[test]
    fn test_breakpoint_hit_display() {
        let err = VivUtilsError::BreakpointHit {
            address: 0x401000,
            reason: Some("user breakpoint".to_string()),
        };
        assert_eq!(format!("{}", err), "Breakpoint hit at address 0x401000");
    }

    #[test]
    fn test_breakpoint_hit_no_reason() {
        let err = VivUtilsError::BreakpointHit {
            address: 0x401000,
            reason: None,
        };
        assert_eq!(format!("{}", err), "Breakpoint hit at address 0x401000");
    }

    #[test]
    fn test_max_instruction_count_display() {
        let err = VivUtilsError::MaxInstructionCount { count: 10000 };
        assert_eq!(
            format!("{}", err),
            "Maximum instruction count 10000 reached"
        );
    }

    #[test]
    fn test_max_hit_count_display() {
        let err = VivUtilsError::MaxHitCount {
            address: 0x401000,
            count: 50,
        };
        assert_eq!(
            format!("{}", err),
            "Maximum hit count 50 reached at address 0x401000"
        );
    }

    #[test]
    fn test_other_error_display() {
        let err = VivUtilsError::Other {
            message: "something went wrong".to_string(),
        };
        assert_eq!(format!("{}", err), "something went wrong");
    }

    #[test]
    fn test_io_error_from_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let err: VivUtilsError = io_err.into();
        assert!(matches!(err, VivUtilsError::Io(_)));
        assert!(format!("{}", err).contains("file not found"));
    }

    #[test]
    fn test_error_is_send_and_sync() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        // VivUtilsError should be Send + Sync for use across threads
        assert_send::<VivUtilsError>();
        assert_sync::<VivUtilsError>();
    }

    #[test]
    fn test_error_debug_impl() {
        let err = VivUtilsError::FunctionNotFound { address: 0x1000 };
        let debug_str = format!("{:?}", err);
        assert!(debug_str.contains("FunctionNotFound"));
        assert!(debug_str.contains("4096")); // 0x1000 in decimal
    }

    #[test]
    fn test_result_type_alias() {
        let ok: VivUtilsResult<u64> = Ok(42);
        assert_eq!(ok.unwrap(), 42);

        let err: VivUtilsResult<u64> = Err(VivUtilsError::Other {
            message: "test".to_string(),
        });
        assert!(err.is_err());
    }

    #[test]
    fn test_error_source_chain() {
        use std::error::Error;
        let io_err = std::io::Error::other("inner");
        let err: VivUtilsError = io_err.into();
        // thiserror #[from] sets the source
        assert!(err.source().is_some());
    }

    #[test]
    fn test_non_from_variants_have_no_source() {
        use std::error::Error;
        let err = VivUtilsError::FunctionNotFound { address: 0x1000 };
        assert!(err.source().is_none());

        let err = VivUtilsError::EmulationStopped {
            reason: "test".to_string(),
        };
        assert!(err.source().is_none());
    }
}
