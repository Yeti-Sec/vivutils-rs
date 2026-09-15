//! Emulation monitors for hooking into execution.

use crate::types::{Address, FunctionApi};
use vivisect_rs::envi::Opcode;

/// Emulator context passed to monitor callbacks.
///
/// This captures the relevant emulator state at the time of the callback,
/// allowing monitors to inspect state without needing mutable emulator access.
/// This mirrors Python FLOSS's approach where `emu` is passed to callbacks.
#[derive(Debug, Clone)]
pub struct EmulatorContext {
    /// Program counter.
    pub pc: Address,
    /// Stack pointer.
    pub sp: Address,
    /// Initial stack pointer (at function entry).
    pub init_sp: Address,
    /// Stack memory snapshot (if captured).
    pub stack_memory: Option<Vec<u8>>,
    /// Register values (name -> value).
    pub registers: std::collections::HashMap<String, u64>,
    /// Instruction count so far.
    pub insn_count: u64,
}

impl EmulatorContext {
    /// Create a new emulator context.
    pub fn new(pc: Address, sp: Address, init_sp: Address) -> Self {
        Self {
            pc,
            sp,
            init_sp,
            stack_memory: None,
            registers: std::collections::HashMap::new(),
            insn_count: 0,
        }
    }

    /// Create context with stack memory.
    pub fn with_stack(pc: Address, sp: Address, init_sp: Address, stack_memory: Vec<u8>) -> Self {
        Self {
            pc,
            sp,
            init_sp,
            stack_memory: Some(stack_memory),
            registers: std::collections::HashMap::new(),
            insn_count: 0,
        }
    }

    /// Add a register value.
    pub fn add_register(&mut self, name: &str, value: u64) {
        self.registers.insert(name.to_string(), value);
    }

    /// Get a register value.
    #[must_use]
    pub fn get_register(&self, name: &str) -> Option<u64> {
        self.registers.get(name).copied()
    }

    /// Get stack frame size.
    pub fn stack_frame_size(&self) -> usize {
        self.init_sp.saturating_sub(self.sp) as usize
    }
}

impl Default for EmulatorContext {
    fn default() -> Self {
        Self::new(0, 0, 0)
    }
}

/// Monitor trait for receiving callbacks during emulation.
///
/// Monitors are collections of callbacks that are invoked at various points:
/// - Pre instruction emulation
/// - Post instruction emulation
/// - During API calls
/// - At block boundaries
///
/// Each callback receives an `EmulatorContext` that provides access to the
/// emulator state at the time of the callback. This mirrors Python FLOSS's
/// approach where the emulator is passed to monitor callbacks.
pub trait Monitor: Send {
    /// Called before each instruction is emulated.
    fn prehook(&mut self, _ctx: &EmulatorContext, _op: &Opcode) -> MonitorResult {
        MonitorResult::Continue
    }

    /// Called after each instruction is emulated.
    fn posthook(&mut self, _ctx: &EmulatorContext, _op: &Opcode) -> MonitorResult {
        MonitorResult::Continue
    }

    /// Called when entering a new basic block.
    fn preblock(&mut self, _ctx: &EmulatorContext) -> MonitorResult {
        MonitorResult::Continue
    }

    /// Called when leaving a basic block.
    fn postblock(&mut self, _ctx: &EmulatorContext, _block_end: Address) -> MonitorResult {
        MonitorResult::Continue
    }

    /// Called during an API call.
    ///
    /// Return `MonitorResult::Handled` if the API was handled.
    fn apicall(
        &mut self,
        _ctx: &EmulatorContext,
        _api: &FunctionApi,
        _argv: &[u64],
    ) -> MonitorResult {
        MonitorResult::Continue
    }

    /// Called when an anomaly is encountered.
    fn log_anomaly(&mut self, _pc: Address, _message: &str) {}

    /// Request stack memory capture in context.
    /// Override to return true if your monitor needs stack memory in callbacks.
    fn needs_stack_memory(&self) -> bool {
        false
    }

    /// Maximum stack size to capture (if needs_stack_memory returns true).
    fn max_stack_capture(&self) -> usize {
        0x1000 // 4KB default
    }
}

/// Result from a monitor callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorResult {
    /// Continue normal execution.
    Continue,
    /// The callback handled the event (e.g., API call was handled).
    Handled,
    /// Stop emulation.
    Stop,
    /// A breakpoint should be triggered.
    Breakpoint,
}

/// Monitor that stops at a specific address.
pub struct UntilVaMonitor {
    /// Target address to stop at.
    target_va: Address,
}

impl UntilVaMonitor {
    /// Create a new monitor that stops at the given address.
    pub fn new(target_va: Address) -> Self {
        Self { target_va }
    }
}

impl Monitor for UntilVaMonitor {
    fn prehook(&mut self, ctx: &EmulatorContext, _op: &Opcode) -> MonitorResult {
        tracing::trace!(
            "[monitor] UntilVa: pc={:#x}, target={:#x}, match={}",
            ctx.pc,
            self.target_va,
            ctx.pc == self.target_va
        );
        if ctx.pc == self.target_va {
            MonitorResult::Breakpoint
        } else {
            MonitorResult::Continue
        }
    }
}

/// Monitor that counts instructions and stops at a maximum.
pub struct MaxInsnMonitor {
    /// Maximum number of instructions.
    max_insn: usize,
    /// Current count.
    counter: usize,
}

impl MaxInsnMonitor {
    /// Create a new monitor with a maximum instruction count.
    pub fn new(max_insn: usize) -> Self {
        Self {
            max_insn,
            counter: 0,
        }
    }

    /// Reset the counter.
    pub fn reset(&mut self) {
        self.counter = 0;
    }

    /// Get the current count.
    pub fn count(&self) -> usize {
        self.counter
    }
}

impl Monitor for MaxInsnMonitor {
    fn prehook(&mut self, _ctx: &EmulatorContext, _op: &Opcode) -> MonitorResult {
        tracing::trace!(
            "[monitor] MaxInsn: count={}, limit={}",
            self.counter,
            self.max_insn
        );
        if self.counter >= self.max_insn {
            MonitorResult::Stop
        } else {
            self.counter += 1;
            MonitorResult::Continue
        }
    }
}

/// Monitor that counts hits per address and stops when max is reached.
pub struct MaxHitMonitor {
    /// Maximum hits per address.
    max_hit: usize,
    /// Hit counts per address.
    counter: std::collections::HashMap<Address, usize>,
}

impl MaxHitMonitor {
    /// Create a new monitor with a maximum hit count.
    pub fn new(max_hit: usize) -> Self {
        Self {
            max_hit,
            counter: std::collections::HashMap::new(),
        }
    }

    /// Reset the counter.
    pub fn reset(&mut self) {
        self.counter.clear();
    }

    /// Get hit count for an address.
    pub fn get_count(&self, addr: Address) -> usize {
        *self.counter.get(&addr).unwrap_or(&0)
    }
}

impl Monitor for MaxHitMonitor {
    fn prehook(&mut self, ctx: &EmulatorContext, _op: &Opcode) -> MonitorResult {
        let count = self.counter.entry(ctx.pc).or_insert(0);
        tracing::trace!(
            "[monitor] MaxHit: pc={:#x}, hits={}, limit={}",
            ctx.pc,
            *count,
            self.max_hit
        );
        if *count >= self.max_hit {
            MonitorResult::Stop
        } else {
            *count += 1;
            MonitorResult::Continue
        }
    }
}

/// Monitor that watches for specific mnemonics.
pub struct MnemonicMonitor {
    /// Mnemonics to watch for.
    mnemonics: Vec<String>,
}

impl MnemonicMonitor {
    /// Create a new monitor watching for specific mnemonics.
    pub fn new(mnemonics: Vec<String>) -> Self {
        Self { mnemonics }
    }
}

impl Monitor for MnemonicMonitor {
    fn prehook(&mut self, _ctx: &EmulatorContext, op: &Opcode) -> MonitorResult {
        let matched = self.mnemonics.iter().any(|m| m == &op.mnem);
        tracing::trace!(
            "[monitor] Mnemonic: pc={:#x}, looking_for={:?}, found={}",
            op.va,
            self.mnemonics,
            matched
        );
        if matched {
            MonitorResult::Breakpoint
        } else {
            MonitorResult::Continue
        }
    }
}

/// Breakpoint monitor.
pub struct BreakpointMonitor {
    /// Set of breakpoint addresses.
    pub breakpoints: std::collections::HashSet<Address>,
}

impl BreakpointMonitor {
    /// Create a new breakpoint monitor.
    pub fn new() -> Self {
        Self {
            breakpoints: std::collections::HashSet::new(),
        }
    }

    /// Add a breakpoint.
    pub fn add(&mut self, addr: Address) {
        self.breakpoints.insert(addr);
    }

    /// Remove a breakpoint.
    pub fn remove(&mut self, addr: Address) {
        self.breakpoints.remove(&addr);
    }
}

impl Default for BreakpointMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor for BreakpointMonitor {
    fn prehook(&mut self, ctx: &EmulatorContext, _op: &Opcode) -> MonitorResult {
        let is_breakpoint = self.breakpoints.contains(&ctx.pc);
        tracing::trace!(
            "[monitor] Breakpoint: pc={:#x}, hit={}",
            ctx.pc,
            is_breakpoint
        );
        if is_breakpoint {
            MonitorResult::Breakpoint
        } else {
            MonitorResult::Continue
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_max_insn_monitor() {
        let mut mon = MaxInsnMonitor::new(5);
        // Simulate 5 pre-hooks
        // We'd need a real Opcode here, so just test the counter
        assert_eq!(mon.count(), 0);
        mon.counter = 4;
        assert_eq!(mon.count(), 4);
        mon.reset();
        assert_eq!(mon.count(), 0);
    }

    #[test]
    fn test_breakpoint_monitor() {
        let mut mon = BreakpointMonitor::new();
        mon.add(0x1000);
        mon.add(0x2000);
        assert!(mon.breakpoints.contains(&0x1000));
        mon.remove(0x1000);
        assert!(!mon.breakpoints.contains(&0x1000));
    }
}
