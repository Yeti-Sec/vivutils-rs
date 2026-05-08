//! Emulator driver infrastructure.
//!
//! Provides strategy patterns for controlling emulation, including:
//! - Monitors for hooking into execution
//! - Hooks for API interception
//! - Calling convention handling
//! - Driver implementations for different use cases

mod calling_convention;
mod driver;
mod hooks;
mod monitor;

#[cfg(feature = "icicle")]
mod workspace_emu;

pub use calling_convention::CallingConvention;
pub use driver::{
    DebuggerDriver, EmulatorDriver, EmulatorSnapshot, FullCoverageDriver, SinglePathDriver,
    StepResult, StepOutcome,
};
pub use hooks::{hook, named_hook, Hook, HookResult, FnHook, NamedHook, RecordedCall, RecordingHook};
pub use monitor::{
    BreakpointMonitor, EmulatorContext, MaxHitMonitor, MaxInsnMonitor, MnemonicMonitor, Monitor,
    MonitorResult, UntilVaMonitor,
};

#[cfg(feature = "icicle")]
pub use workspace_emu::WorkspaceEmulator;

/// Re-export full emulator snapshot type for complete state capture.
#[cfg(feature = "icicle")]
pub use vivisect_rs::emulator::FullEmulatorSnapshot;

use crate::error::VivUtilsError;
use crate::types::Address;

/// Stop emulation exception.
#[derive(Debug, Clone)]
pub struct StopEmulation {
    /// Reason for stopping.
    pub reason: String,
}

impl StopEmulation {
    /// Create a new stop emulation exception.
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for StopEmulation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StopEmulation: {}", self.reason)
    }
}

impl std::error::Error for StopEmulation {}

impl From<StopEmulation> for VivUtilsError {
    fn from(e: StopEmulation) -> Self {
        VivUtilsError::EmulationStopped { reason: e.reason }
    }
}

/// Breakpoint hit during emulation.
#[derive(Debug, Clone)]
pub struct BreakpointHit {
    /// Address where breakpoint was hit.
    pub va: Address,
    /// Optional reason.
    pub reason: Option<String>,
}

impl BreakpointHit {
    /// Create a new breakpoint hit.
    pub fn new(va: Address) -> Self {
        Self { va, reason: None }
    }

    /// Create a breakpoint hit with a reason.
    pub fn with_reason(va: Address, reason: impl Into<String>) -> Self {
        Self {
            va,
            reason: Some(reason.into()),
        }
    }
}

impl std::fmt::Display for BreakpointHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(ref reason) = self.reason {
            write!(f, "BreakpointHit at {:#x}: {}", self.va, reason)
        } else {
            write!(f, "BreakpointHit at {:#x}", self.va)
        }
    }
}

impl std::error::Error for BreakpointHit {}

impl From<BreakpointHit> for VivUtilsError {
    fn from(e: BreakpointHit) -> Self {
        VivUtilsError::BreakpointHit {
            address: e.va,
            reason: e.reason,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- StopEmulation tests ----

    #[test]
    fn test_stop_emulation_new() {
        let stop = StopEmulation::new("out of fuel");
        assert_eq!(stop.reason, "out of fuel");
    }

    #[test]
    fn test_stop_emulation_new_from_string() {
        let stop = StopEmulation::new(String::from("owned reason"));
        assert_eq!(stop.reason, "owned reason");
    }

    #[test]
    fn test_stop_emulation_display() {
        let stop = StopEmulation::new("maximum instructions exceeded");
        assert_eq!(
            format!("{}", stop),
            "StopEmulation: maximum instructions exceeded"
        );
    }

    #[test]
    fn test_stop_emulation_debug() {
        let stop = StopEmulation::new("test");
        let debug = format!("{:?}", stop);
        assert!(debug.contains("StopEmulation"));
        assert!(debug.contains("test"));
    }

    #[test]
    fn test_stop_emulation_implements_error() {
        let stop = StopEmulation::new("err");
        let err: &dyn std::error::Error = &stop;
        assert!(err.source().is_none());
        assert_eq!(err.to_string(), "StopEmulation: err");
    }

    #[test]
    fn test_stop_emulation_clone() {
        let stop = StopEmulation::new("clone me");
        let cloned = stop.clone();
        assert_eq!(stop.reason, cloned.reason);
    }

    #[test]
    fn test_stop_emulation_to_vivutils_error() {
        let stop = StopEmulation::new("halted");
        let err: VivUtilsError = stop.into();
        match err {
            VivUtilsError::EmulationStopped { reason } => {
                assert_eq!(reason, "halted");
            }
            _ => panic!("Expected EmulationStopped variant"),
        }
    }

    #[test]
    fn test_stop_emulation_empty_reason() {
        let stop = StopEmulation::new("");
        assert_eq!(format!("{}", stop), "StopEmulation: ");
        let err: VivUtilsError = stop.into();
        match err {
            VivUtilsError::EmulationStopped { reason } => {
                assert_eq!(reason, "");
            }
            _ => panic!("Expected EmulationStopped variant"),
        }
    }

    // ---- BreakpointHit tests ----

    #[test]
    fn test_breakpoint_hit_new() {
        let bp = BreakpointHit::new(0x401000);
        assert_eq!(bp.va, 0x401000);
        assert!(bp.reason.is_none());
    }

    #[test]
    fn test_breakpoint_hit_with_reason() {
        let bp = BreakpointHit::with_reason(0x401000, "user requested");
        assert_eq!(bp.va, 0x401000);
        assert_eq!(bp.reason.as_deref(), Some("user requested"));
    }

    #[test]
    fn test_breakpoint_hit_display_without_reason() {
        let bp = BreakpointHit::new(0x401000);
        assert_eq!(format!("{}", bp), "BreakpointHit at 0x401000");
    }

    #[test]
    fn test_breakpoint_hit_display_with_reason() {
        let bp = BreakpointHit::with_reason(0x401000, "hardware bp");
        assert_eq!(
            format!("{}", bp),
            "BreakpointHit at 0x401000: hardware bp"
        );
    }

    #[test]
    fn test_breakpoint_hit_debug() {
        let bp = BreakpointHit::new(0xDEAD);
        let debug = format!("{:?}", bp);
        assert!(debug.contains("BreakpointHit"));
        assert!(debug.contains("57005")); // 0xDEAD in decimal
    }

    #[test]
    fn test_breakpoint_hit_implements_error() {
        let bp = BreakpointHit::new(0x1000);
        let err: &dyn std::error::Error = &bp;
        assert!(err.source().is_none());
    }

    #[test]
    fn test_breakpoint_hit_clone() {
        let bp = BreakpointHit::with_reason(0x1000, "test");
        let cloned = bp.clone();
        assert_eq!(bp.va, cloned.va);
        assert_eq!(bp.reason, cloned.reason);
    }

    #[test]
    fn test_breakpoint_hit_to_vivutils_error_no_reason() {
        let bp = BreakpointHit::new(0x401000);
        let err: VivUtilsError = bp.into();
        match err {
            VivUtilsError::BreakpointHit { address, reason } => {
                assert_eq!(address, 0x401000);
                assert!(reason.is_none());
            }
            _ => panic!("Expected BreakpointHit variant"),
        }
    }

    #[test]
    fn test_breakpoint_hit_to_vivutils_error_with_reason() {
        let bp = BreakpointHit::with_reason(0x401000, "hook");
        let err: VivUtilsError = bp.into();
        match err {
            VivUtilsError::BreakpointHit { address, reason } => {
                assert_eq!(address, 0x401000);
                assert_eq!(reason.as_deref(), Some("hook"));
            }
            _ => panic!("Expected BreakpointHit variant"),
        }
    }

    #[test]
    fn test_breakpoint_hit_with_reason_from_string() {
        let bp = BreakpointHit::with_reason(0x1000, String::from("owned reason"));
        assert_eq!(bp.reason.as_deref(), Some("owned reason"));
    }

    #[test]
    fn test_breakpoint_hit_zero_address() {
        let bp = BreakpointHit::new(0);
        assert_eq!(format!("{}", bp), "BreakpointHit at 0x0");
    }

    #[test]
    fn test_breakpoint_hit_max_address() {
        let bp = BreakpointHit::new(u64::MAX);
        let display = format!("{}", bp);
        assert!(display.starts_with("BreakpointHit at 0x"));
        assert!(display.contains("ffffffffffffffff"));
    }
}
