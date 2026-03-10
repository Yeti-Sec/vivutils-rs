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
pub use rust_vivisect::emulator::FullEmulatorSnapshot;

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
