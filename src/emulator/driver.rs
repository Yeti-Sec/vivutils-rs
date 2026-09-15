//! Emulator driver implementations.
//!
//! Provides strategy patterns for controlling emulator instances:
//! - `EmulatorDriver` - Base driver with hook/monitor support
//! - `DebuggerDriver` - Debugger-like operations (stepi, stepo, run_to_va)
//! - `FullCoverageDriver` - Explores all code paths from an entry
//! - `SinglePathDriver` - Runs to a target VA via brute force

use super::calling_convention::CallingConvention;
use super::hooks::{Hook, HookResult};
use super::monitor::{EmulatorContext, Monitor, MonitorResult};
use crate::error::{VivUtilsError, VivUtilsResult};
use crate::types::{Address, FunctionApi};
use std::any::Any;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use vivisect_rs::core::VivWorkspace;
use vivisect_rs::emulator::{CpuEmulator, StopReason};
use vivisect_rs::envi::archs::{X86Disassembler, X86Mode};
use vivisect_rs::envi::Opcode;

/// Emulator snapshot for state saving/restoring.
#[derive(Debug, Clone)]
pub struct EmulatorSnapshot {
    /// Program counter.
    pub pc: Address,
    /// Stack pointer.
    pub sp: Address,
    /// General purpose registers (name -> value).
    pub registers: HashMap<String, u64>,
    /// Memory regions that changed.
    pub memory_deltas: Vec<(Address, Vec<u8>)>,
}

impl EmulatorSnapshot {
    /// Create a new empty snapshot.
    pub fn new(pc: Address, sp: Address) -> Self {
        Self {
            pc,
            sp,
            registers: HashMap::new(),
            memory_deltas: Vec::new(),
        }
    }

    /// Capture a basic snapshot from an emulator (PC and SP only).
    ///
    /// WARNING: This captures PC and SP only. For BFS exploration that requires
    /// correct state restoration across branches, use `capture_full` instead.
    /// This minimal version is only suitable when you know register state doesn't matter.
    pub fn capture<E: CpuEmulator>(emu: &E, _is_64bit: bool) -> Self {
        let snapshot = Self {
            pc: emu.get_pc(),
            sp: emu.get_sp(),
            registers: HashMap::new(),
            memory_deltas: Vec::new(),
        };
        tracing::trace!(
            "[driver] snapshot capture: pc={:#x}, sp={:#x}",
            snapshot.pc,
            snapshot.sp
        );
        snapshot
    }

    /// Capture a snapshot from an emulator with read-only access.
    /// Uses get_snapshot_registers trait method for safe register capture.
    pub fn capture_readonly<E: CpuEmulator>(emu: &mut E, is_64bit: bool) -> Self {
        let mut registers = HashMap::new();

        // Capture registers based on architecture using read-only access
        // This requires the emulator to implement snapshot_registers()
        if is_64bit {
            // Try to read common x64 registers
            for name in &[
                "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15", "EFLAGS",
            ] {
                if let Ok(val) = emu.read_register(name) {
                    registers.insert(name.to_string(), val);
                }
            }
        } else {
            // Try to read common x86 registers
            for name in &["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP", "EFLAGS"] {
                if let Ok(val) = emu.read_register(name) {
                    registers.insert(name.to_string(), val);
                }
            }
        }

        Self {
            pc: emu.get_pc(),
            sp: emu.get_sp(),
            registers,
            memory_deltas: Vec::new(),
        }
    }

    /// Capture a full snapshot including all registers.
    ///
    /// Requires mutable reference because register reads may update internal state.
    pub fn capture_full<E: CpuEmulator>(emu: &mut E, is_64bit: bool) -> Self {
        let mut registers = HashMap::new();

        // Capture registers based on architecture
        if is_64bit {
            for name in &[
                "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "R8", "R9", "R10", "R11", "R12",
                "R13", "R14", "R15",
            ] {
                if let Ok(val) = emu.read_register(name) {
                    registers.insert(name.to_string(), val);
                }
            }
        } else {
            for name in &["EAX", "EBX", "ECX", "EDX", "ESI", "EDI", "EBP"] {
                if let Ok(val) = emu.read_register(name) {
                    registers.insert(name.to_string(), val);
                }
            }
        }

        // Capture flags if available
        if let Ok(val) = emu.read_register("EFLAGS") {
            registers.insert("EFLAGS".to_string(), val);
        }

        let snapshot = Self {
            pc: emu.get_pc(),
            sp: emu.get_sp(),
            registers,
            memory_deltas: Vec::new(),
        };
        tracing::trace!(
            "[driver] snapshot capture_full: pc={:#x}, sp={:#x}, reg_count={}",
            snapshot.pc,
            snapshot.sp,
            snapshot.registers.len()
        );
        snapshot
    }

    /// Restore snapshot to an emulator.
    #[must_use]
    pub fn restore<E: CpuEmulator>(&self, emu: &mut E) -> VivUtilsResult<()> {
        tracing::trace!(
            "[driver] snapshot restore: target_pc={:#x}, target_sp={:#x}",
            self.pc,
            self.sp
        );
        // Restore program counter
        emu.set_pc(self.pc).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to restore PC: {}", e),
        })?;

        // Restore stack pointer
        let sp_reg = if emu.pointer_size() == 8 {
            "RSP"
        } else {
            "ESP"
        };
        emu.write_register(sp_reg, self.sp)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to restore SP: {}", e),
            })?;

        // Restore general purpose registers
        for (name, value) in &self.registers {
            if let Err(e) = emu.write_register(name, *value) {
                tracing::trace!("Failed to restore register {}: {}", name, e);
            }
        }

        // Restore memory deltas
        for (addr, data) in &self.memory_deltas {
            if let Err(e) = emu.write_memory(*addr, data) {
                tracing::trace!("Failed to restore memory at {:#x}: {}", addr, e);
            }
        }

        Ok(())
    }

    /// Add a memory delta to track.
    pub fn add_memory_delta(&mut self, addr: Address, data: Vec<u8>) {
        self.memory_deltas.push((addr, data));
    }
}

/// Result of a driver step operation.
#[derive(Debug, Clone)]
pub enum StepResult {
    /// Continue execution.
    Continue,
    /// Stepped into a function call.
    SteppedInto(Address),
    /// Stepped over a function call (hook handled it).
    SteppedOver,
    /// Execution returned.
    Returned,
    /// Breakpoint hit.
    Breakpoint(Address, String),
    /// Maximum instructions reached.
    MaxInsn(usize),
    /// Maximum hits reached.
    MaxHit(Address, usize),
    /// Emulation stopped.
    Stopped(String),
    /// Memory fault.
    MemoryFault(Address),
}

/// Result of stepping one instruction with full error handling.
#[derive(Debug)]
pub enum StepOutcome {
    /// Normal step completed.
    Ok {
        /// Whether instruction falls through.
        falls_through: bool,
        /// Branch targets.
        branches: Vec<Address>,
    },
    /// Unsupported instruction - should skip.
    Unsupported {
        /// Size of instruction to skip.
        skip_size: usize,
    },
    /// Invalid instruction - should stop this path.
    Invalid,
    /// Hit alignment bytes (CC/INT3).
    Alignment,
    /// Monitor/hook stopped execution.
    Stopped,
}

/// Base emulator driver.
///
/// This is a superclass for strategies for controlling emulator instances.
/// It provides a way to add monitors and hooks, and handles API calls.
pub struct EmulatorDriver<E: CpuEmulator> {
    /// The underlying emulator.
    emu: E,
    /// Monitors for execution callbacks.
    pub(crate) monitors: Vec<Box<dyn Monitor>>,
    /// Hooks for API interception.
    hooks: Vec<Box<dyn Hook>>,
    /// Disassembler for x86.
    disasm: X86Disassembler,
    /// Optional workspace for API lookups.
    workspace: Option<Arc<VivWorkspace>>,
    /// Initial stack pointer (for context tracking in monitors).
    init_sp: Address,
}

impl<E: CpuEmulator> EmulatorDriver<E> {
    /// Create a new emulator driver.
    pub fn new(emu: E) -> Self {
        let mode = if emu.pointer_size() == 8 {
            X86Mode::Mode64
        } else {
            X86Mode::Mode32
        };
        let init_sp = emu.get_sp();
        Self {
            emu,
            monitors: Vec::new(),
            hooks: Vec::new(),
            disasm: X86Disassembler::new(mode),
            workspace: None,
            init_sp,
        }
    }

    /// Set initial stack pointer (for context tracking in monitors).
    pub fn set_init_sp(&mut self, sp: Address) {
        self.init_sp = sp;
    }

    /// Get initial stack pointer.
    pub fn get_init_sp(&self) -> Address {
        self.init_sp
    }

    /// Create a new emulator driver with explicit mode.
    pub fn with_mode(emu: E, is_64bit: bool) -> Self {
        let mode = if is_64bit {
            X86Mode::Mode64
        } else {
            X86Mode::Mode32
        };
        let init_sp = emu.get_sp();
        Self {
            emu,
            monitors: Vec::new(),
            hooks: Vec::new(),
            disasm: X86Disassembler::new(mode),
            workspace: None,
            init_sp,
        }
    }

    /// Create a new emulator driver with workspace for API lookups.
    pub fn with_workspace(emu: E, workspace: Arc<VivWorkspace>) -> Self {
        let mode = if emu.pointer_size() == 8 {
            X86Mode::Mode64
        } else {
            X86Mode::Mode32
        };
        let init_sp = emu.get_sp();
        Self {
            emu,
            monitors: Vec::new(),
            hooks: Vec::new(),
            disasm: X86Disassembler::new(mode),
            workspace: Some(workspace),
            init_sp,
        }
    }

    /// Create an EmulatorContext for monitor callbacks.
    fn create_context(&self) -> EmulatorContext {
        let pc = self.emu.get_pc();
        let sp = self.emu.get_sp();
        EmulatorContext::new(pc, sp, self.init_sp)
    }

    /// Set the workspace for API lookups.
    pub fn set_workspace(&mut self, workspace: Arc<VivWorkspace>) {
        self.workspace = Some(workspace);
    }

    /// Check if 64-bit mode.
    fn is_64bit(&self) -> bool {
        self.emu.pointer_size() == 8
    }

    /// Get reference to the emulator.
    pub fn emu(&self) -> &E {
        &self.emu
    }

    /// Get mutable reference to the emulator.
    pub fn emu_mut(&mut self) -> &mut E {
        &mut self.emu
    }

    /// Consume the driver and return the emulator.
    pub fn into_inner(self) -> E {
        self.emu
    }

    /// Add a monitor.
    pub fn add_monitor(&mut self, monitor: impl Monitor + 'static) {
        self.monitors.push(Box::new(monitor));
    }

    /// Remove all monitors.
    pub fn clear_monitors(&mut self) {
        self.monitors.clear();
    }

    /// Add a hook.
    pub fn add_hook(&mut self, hook: impl Hook + 'static) {
        self.hooks.push(Box::new(hook));
    }

    /// Remove all hooks.
    pub fn clear_hooks(&mut self) {
        self.hooks.clear();
    }

    /// Get program counter.
    pub fn get_pc(&self) -> Address {
        self.emu.get_pc()
    }

    /// Set program counter.
    #[must_use]
    pub fn set_pc(&mut self, pc: Address) -> VivUtilsResult<()> {
        self.emu.set_pc(pc).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to set PC: {}", e),
        })
    }

    /// Get stack pointer.
    pub fn get_sp(&self) -> Address {
        self.emu.get_sp()
    }

    /// Parse opcode at address.
    #[must_use]
    pub fn parse_opcode(&mut self, va: Address) -> VivUtilsResult<Opcode> {
        // Read bytes for disassembly
        let bytes = self
            .emu
            .read_memory(va, 16)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read memory at {:#x}: {}", va, e),
            })?;

        self.disasm
            .disassemble(&bytes, va)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to disassemble at {:#x}: {:?}", va, e),
            })
    }

    /// Check if an opcode is a call instruction.
    pub fn is_call(op: &Opcode) -> bool {
        op.is_call()
    }

    /// Check if an opcode is a jmp instruction.
    pub fn is_jmp(op: &Opcode) -> bool {
        op.mnem == "jmp"
    }

    /// Check if an opcode is a ret instruction.
    pub fn is_ret(op: &Opcode) -> bool {
        op.is_return()
    }

    /// Make create_context public for drivers.
    pub fn make_context(&self) -> EmulatorContext {
        self.create_context()
    }

    /// Call prehook on all monitors.
    fn call_prehooks(&mut self, op: &Opcode) -> MonitorResult {
        // Create context before taking mutable borrow of monitors
        let pc = self.emu.get_pc();
        let sp = self.emu.get_sp();
        let ctx = EmulatorContext::new(pc, sp, self.init_sp);
        for mon in &mut self.monitors {
            match mon.prehook(&ctx, op) {
                MonitorResult::Continue => continue,
                other => return other,
            }
        }
        MonitorResult::Continue
    }

    /// Call posthook on all monitors.
    fn call_posthooks(&mut self, op: &Opcode) -> MonitorResult {
        // Create context before taking mutable borrow of monitors
        let pc = self.emu.get_pc();
        let sp = self.emu.get_sp();
        let ctx = EmulatorContext::new(pc, sp, self.init_sp);
        for mon in &mut self.monitors {
            match mon.posthook(&ctx, op) {
                MonitorResult::Continue => continue,
                other => return other,
            }
        }
        MonitorResult::Continue
    }

    /// Get the calling convention for a function.
    ///
    /// A named convention is parsed strictly: an unrecognized name is an error,
    /// never silently substituted with a default ABI (review findings #2/#8).
    /// When no name is supplied the architecture default is used (an explicit,
    /// documented choice — not a fallback for an unknown name).
    pub fn get_calling_convention(
        &self,
        conv_name: Option<&str>,
    ) -> VivUtilsResult<CallingConvention> {
        match conv_name {
            Some(name) => CallingConvention::try_from_name(name),
            None => Ok(if self.is_64bit() {
                CallingConvention::MsX64 // architecture default: Windows x64
            } else {
                CallingConvention::Cdecl // architecture default: i386 (matches vivisect)
            }),
        }
    }

    /// Get the function API for an address.
    ///
    /// If a workspace is available, looks up the function info.
    /// Otherwise returns an unknown API.
    fn get_call_api(&self, target: Address) -> FunctionApi {
        if let Some(ref ws) = self.workspace {
            // Try to get function info from workspace
            if let Some(func_meta) = ws.get_function(target) {
                let name = func_meta
                    .name
                    .clone()
                    .or_else(|| ws.get_name(target).map(|s| s.to_string()))
                    .unwrap_or_else(|| format!("sub_{:x}", target));

                let args: Vec<(String, String)> = func_meta.args.clone();

                return FunctionApi::new(
                    func_meta
                        .ret_type
                        .clone()
                        .unwrap_or_else(|| "int".to_string()),
                    String::new(),
                    func_meta.calling_convention.clone(),
                    name,
                    args,
                );
            }

            // Try to get just the name from symbol table
            if let Some(name) = ws.get_name(target) {
                return FunctionApi::new(
                    "int".to_string(),
                    String::new(),
                    None,
                    name.to_string(),
                    Vec::new(),
                );
            }
        }

        // Fallback to unknown
        FunctionApi::unknown(target)
    }

    /// Handle a hook for an API call.
    ///
    /// Returns Some((handled, argc)) if a hook handled the call, None otherwise.
    /// If handled, the hook should have set up the return properly.
    fn handle_hook(&mut self, target: Address, api: &FunctionApi) -> VivUtilsResult<Option<bool>> {
        tracing::trace!(
            "[driver] handle_hook: name={}, target={:#x}",
            api.function_name,
            target
        );
        // Get the calling convention
        let conv = self.get_calling_convention(api.calling_convention.as_deref())?;

        // Get arguments based on calling convention
        let argc = api.args.len().max(8); // Get at least 8 args for generic hooks
        let argv = conv.get_call_args(&mut self.emu, argc)?;

        // Try monitors' apicall first (higher priority like Python)
        let ctx = self.create_context();
        for mon in &mut self.monitors {
            match mon.apicall(&ctx, api, &argv) {
                MonitorResult::Handled => {
                    tracing::debug!("Monitor handled call to {:?}", api.function_name);
                    return Ok(Some(true));
                }
                MonitorResult::Stop => {
                    return Err(VivUtilsError::EmulationStopped {
                        reason: "Monitor requested stop".to_string(),
                    });
                }
                _ => continue,
            }
        }

        // Try hooks
        for hook in &mut self.hooks {
            match hook.handle(api, &argv) {
                HookResult::Handled => {
                    tracing::debug!("Hook handled call to {:?}", api.function_name);
                    return Ok(Some(true));
                }
                HookResult::StopEmulation => {
                    return Err(VivUtilsError::EmulationStopped {
                        reason: "Hook requested stop".to_string(),
                    });
                }
                HookResult::NotHandled => continue,
            }
        }

        tracing::trace!(
            "[driver] handle_hook: no handler matched for {}",
            api.function_name
        );
        Ok(None)
    }

    /// Skip a function call by returning immediately with a value.
    ///
    /// This properly cleans up the stack based on the calling convention.
    #[must_use]
    pub fn skip_call(&mut self, api: &FunctionApi, ret_val: u64) -> VivUtilsResult<()> {
        tracing::trace!(
            "[driver] skip_call: func={}, ret_val={:#x}, pc={:#x}",
            api.function_name,
            ret_val,
            self.emu.get_pc()
        );
        let conv = self.get_calling_convention(api.calling_convention.as_deref())?;
        let argc = api.args.len();
        conv.exec_call_return(&mut self.emu, ret_val, argc)
    }

    /// Handle a call instruction.
    ///
    /// If `avoid_calls` is true, step over the call (handle via hook or skip).
    /// Returns true if stepped into the call, false if handled/skipped.
    #[must_use]
    pub fn handle_call(&mut self, op: &Opcode, avoid_calls: bool) -> VivUtilsResult<bool> {
        let pc = self.get_pc();
        tracing::trace!(
            "[driver] handle_call: pc={:#x}, avoid_calls={}",
            pc,
            avoid_calls
        );

        // Execute the call to push return address and jump to target
        self.emu.step().map_err(|e| VivUtilsError::Other {
            message: format!("Failed to execute call: {}", e),
        })?;

        let target = self.get_pc();
        tracing::trace!("[driver] handle_call: target={:#x}, pc={:#x}", target, pc);

        // Get the API for this call
        let api = self.get_call_api(target);

        // Try to handle via hook
        if let Some(handled) = self.handle_hook(target, &api)? {
            if handled {
                // Hook handled it - verify PC is correct
                let expected_return = pc + op.size as u64;
                if self.get_pc() != expected_return {
                    tracing::warn!(
                        "Hook did not restore PC correctly after call from {:#x}, expected {:#x}, found {:#x}",
                        pc, expected_return, self.get_pc()
                    );
                    // Set it ourselves
                    self.set_pc(expected_return)?;
                }
                return Ok(false);
            }
        }

        if avoid_calls {
            // Skip the call using proper calling convention
            self.skip_call(&api, 0)?;

            // Verify PC
            let expected_return = pc + op.size as u64;
            if self.get_pc() != expected_return {
                tracing::warn!(
                    "skip_call did not restore PC correctly, expected {:#x}, found {:#x}",
                    expected_return,
                    self.get_pc()
                );
            }

            return Ok(false);
        }

        // Stepped into the function
        Ok(true)
    }

    /// Handle a jmp instruction.
    ///
    /// Matches Python's handle_jmp behavior:
    /// 1. Execute the jmp
    /// 2. If target is NOT a known function → normal jmp, return true
    /// 3. If target IS a function (tail call) → try hooks, skip if needed
    ///
    /// Returns true if followed the jmp, false if handled as tail call.
    #[must_use]
    pub fn handle_jmp(&mut self, op: &Opcode, avoid_calls: bool) -> VivUtilsResult<bool> {
        let pc = self.get_pc();
        tracing::trace!(
            "[driver] handle_jmp: pc={:#x}, avoid_calls={}",
            pc,
            avoid_calls
        );

        // Execute the jump
        let step_result = self.emu.step();

        // Handle potential segmentation violation (jump to invalid address)
        let target = match step_result {
            Ok(_) => self.get_pc(),
            Err(e) => {
                // Try to determine the target from the opcode branches
                // (matches Python's SegmentationViolation handling)
                let mut branch_target = None;
                for (tgt, _flags) in op.get_branches() {
                    if let Some(va) = tgt {
                        branch_target = Some(va);
                        break;
                    }
                }

                match branch_target {
                    Some(va) if self.is_function_or_tainted(va) => va,
                    _ => {
                        tracing::debug!("Jump execution failed: {}", e);
                        return Err(VivUtilsError::Other {
                            message: format!("Failed to execute jmp: {}", e),
                        });
                    }
                }
            }
        };

        tracing::trace!("[driver] handle_jmp: target={:#x}, pc={:#x}", target, pc);
        // Check if target is a known function entry (tail call detection).
        // Python: if not self.is_function_or_tainted(target): return True (normal jmp)
        if !self.is_function_or_tainted(target) {
            // Normal intra-function jump, PC is at target
            return Ok(true);
        }

        // Target is a function entry → this is a tail call.
        // Try hooks first (same priority chain as handle_call).
        let api = self.get_call_api(target);

        if let Some(handled) = self.handle_hook(target, &api)? {
            if handled {
                // Hook handled the tail call
                let expected_return = pc + op.size as u64;
                if self.get_pc() != expected_return {
                    self.set_pc(expected_return)?;
                }
                return Ok(false);
            }
        }

        if avoid_calls {
            // Skip the tail call using proper calling convention
            self.skip_call(&api, 0)?;
            return Ok(false);
        }

        // Step into the tail call target
        Ok(true)
    }

    /// Check if an address is a known function entry point.
    ///
    /// Matches Python's `is_function_or_tainted()`.
    /// Note: Rust vivisect does not implement taint tracking,
    /// so we only check the function table.
    fn is_function_or_tainted(&self, va: Address) -> bool {
        if let Some(ref ws) = self.workspace {
            ws.is_function(va)
        } else {
            false
        }
    }

    /// Execute a single instruction.
    ///
    /// Handles memory faults by advancing the PC past the faulting instruction
    /// to prevent BFS exploration from getting stuck.
    #[must_use]
    pub fn execute_opcode(&mut self, op: &Opcode) -> VivUtilsResult<()> {
        tracing::trace!("[driver] execute_opcode: pc={:#x}, mnem={}", op.va, op.mnem);
        let result = self.emu.step();
        let pc_after = self.emu.get_pc();
        tracing::trace!("[driver] execute_opcode: pc_after={:#x}", pc_after);

        // Check for memory faults - if PC didn't advance, manually advance it
        // This matches Python vivisect behavior where memory faults don't stall exploration
        if let Ok(StopReason::MemoryFault(_fault_addr)) = &result {
            // If PC didn't advance past the instruction, skip over it
            let expected_pc = op.va + op.size as u64;
            if pc_after == op.va {
                tracing::debug!(
                    "MemoryFault at {:#x}, PC stuck at {:#x}, advancing to {:#x}",
                    _fault_addr,
                    pc_after,
                    expected_pc
                );
                self.emu
                    .set_pc(expected_pc)
                    .map_err(|e| VivUtilsError::Other {
                        message: format!("Failed to advance PC past memory fault: {}", e),
                    })?;
            }
        }

        result.map_err(|e| VivUtilsError::Other {
            message: format!("Failed to execute opcode: {}", e),
        })?;
        Ok(())
    }
}

/// Debugger-like emulator driver.
///
/// Supports debugger operations like stepi, stepo, run_to_va, breakpoints, etc.
pub struct DebuggerDriver<E: CpuEmulator> {
    /// Base driver.
    driver: EmulatorDriver<E>,
    /// Maximum instruction count.
    max_insn: usize,
    /// Maximum hits per address.
    max_hit: usize,
    /// Breakpoints.
    pub breakpoints: HashSet<Address>,
    /// Instruction counter.
    insn_counter: usize,
    /// Hit counter per address.
    hit_counter: HashMap<Address, usize>,
}

impl<E: CpuEmulator> DebuggerDriver<E> {
    /// Create a new debugger driver.
    pub fn new(emu: E) -> Self {
        Self::with_limits(emu, usize::MAX, usize::MAX)
    }

    /// Create a driver with instruction and hit limits.
    pub fn with_limits(emu: E, max_insn: usize, max_hit: usize) -> Self {
        Self {
            driver: EmulatorDriver::new(emu),
            max_insn,
            max_hit,
            breakpoints: HashSet::new(),
            insn_counter: 0,
            hit_counter: HashMap::new(),
        }
    }

    /// Get reference to the base driver.
    pub fn driver(&self) -> &EmulatorDriver<E> {
        &self.driver
    }

    /// Get mutable reference to the base driver.
    pub fn driver_mut(&mut self) -> &mut EmulatorDriver<E> {
        &mut self.driver
    }

    /// Get reference to the emulator.
    pub fn emu(&self) -> &E {
        self.driver.emu()
    }

    /// Get mutable reference to the emulator.
    pub fn emu_mut(&mut self) -> &mut E {
        self.driver.emu_mut()
    }

    /// Consume the driver and return the emulator.
    pub fn into_inner(self) -> E {
        self.driver.into_inner()
    }

    /// Add a monitor.
    pub fn add_monitor(&mut self, monitor: impl Monitor + 'static) {
        self.driver.add_monitor(monitor);
    }

    /// Add a hook.
    pub fn add_hook(&mut self, hook: impl Hook + 'static) {
        self.driver.add_hook(hook);
    }

    /// Add a breakpoint.
    pub fn add_breakpoint(&mut self, addr: Address) {
        self.breakpoints.insert(addr);
    }

    /// Remove a breakpoint.
    pub fn remove_breakpoint(&mut self, addr: Address) {
        self.breakpoints.remove(&addr);
    }

    /// Get program counter.
    pub fn get_pc(&self) -> Address {
        self.driver.get_pc()
    }

    /// Set program counter.
    #[must_use]
    pub fn set_pc(&mut self, pc: Address) -> VivUtilsResult<()> {
        self.driver.set_pc(pc)
    }

    /// Get stack pointer.
    pub fn get_sp(&self) -> Address {
        self.driver.get_sp()
    }

    /// Reset counters.
    pub fn reset(&mut self) {
        self.insn_counter = 0;
        self.hit_counter.clear();
    }

    /// Get instruction count.
    pub fn instruction_count(&self) -> usize {
        self.insn_counter
    }

    /// Check limits and breakpoints.
    fn check_limits(&mut self, pc: Address) -> StepResult {
        // Check breakpoint
        if self.breakpoints.contains(&pc) {
            return StepResult::Breakpoint(pc, "breakpoint".to_string());
        }

        // Check instruction limit
        if self.insn_counter >= self.max_insn {
            return StepResult::MaxInsn(self.max_insn);
        }

        // Check hit limit
        let hits = self.hit_counter.entry(pc).or_insert(0);
        if *hits >= self.max_hit {
            return StepResult::MaxHit(pc, self.max_hit);
        }

        self.insn_counter += 1;
        *hits += 1;

        StepResult::Continue
    }

    /// Step one instruction.
    ///
    /// If `avoid_calls` is true, step over calls (don't enter functions).
    #[must_use]
    pub fn step(&mut self, avoid_calls: bool) -> VivUtilsResult<StepResult> {
        let pc = self.driver.get_pc();

        // Check limits first
        let limit_check = self.check_limits(pc);
        if !matches!(limit_check, StepResult::Continue) {
            return Ok(limit_check);
        }

        // Parse opcode
        let op = self.driver.parse_opcode(pc)?;

        // Call prehooks
        match self.driver.call_prehooks(&op) {
            MonitorResult::Continue => {}
            MonitorResult::Handled => return Ok(StepResult::SteppedOver),
            MonitorResult::Stop => return Ok(StepResult::Stopped("Monitor stopped".to_string())),
            MonitorResult::Breakpoint => {
                return Ok(StepResult::Breakpoint(pc, "monitor".to_string()))
            }
        }

        // Execute based on instruction type
        let result = if EmulatorDriver::<E>::is_call(&op) {
            if self.driver.handle_call(&op, avoid_calls)? {
                StepResult::SteppedInto(self.driver.get_pc())
            } else {
                StepResult::SteppedOver
            }
        } else if EmulatorDriver::<E>::is_jmp(&op) {
            if self.driver.handle_jmp(&op, avoid_calls)? {
                StepResult::Continue
            } else {
                StepResult::SteppedOver
            }
        } else if EmulatorDriver::<E>::is_ret(&op) {
            self.driver.execute_opcode(&op)?;
            StepResult::Returned
        } else {
            self.driver.execute_opcode(&op)?;
            StepResult::Continue
        };

        // Call posthooks
        let end_pc = self.driver.get_pc();
        match self.driver.call_posthooks(&op) {
            MonitorResult::Continue | MonitorResult::Handled => {}
            MonitorResult::Stop => return Ok(StepResult::Stopped("Monitor stopped".to_string())),
            MonitorResult::Breakpoint => {
                return Ok(StepResult::Breakpoint(end_pc, "monitor".to_string()))
            }
        }

        Ok(result)
    }

    /// Step over - step one instruction, skipping function calls.
    #[must_use]
    pub fn stepo(&mut self) -> VivUtilsResult<StepResult> {
        self.step(true)
    }

    /// Step into - step one instruction, entering function calls.
    #[must_use]
    pub fn stepi(&mut self) -> VivUtilsResult<StepResult> {
        self.step(false)
    }

    /// Run until breakpoint or limit is reached.
    #[must_use]
    pub fn run(&mut self) -> VivUtilsResult<StepResult> {
        self.reset();

        loop {
            match self.stepi()? {
                StepResult::Continue | StepResult::SteppedInto(_) | StepResult::SteppedOver => {
                    continue
                }
                result => return Ok(result),
            }
        }
    }

    /// Run until reaching a specific address.
    #[must_use]
    pub fn run_to_va(&mut self, target_va: Address) -> VivUtilsResult<StepResult> {
        self.reset();
        self.add_breakpoint(target_va);

        let result = self.run();

        self.remove_breakpoint(target_va);

        // Check if we actually reached the target
        if self.get_pc() == target_va {
            return Ok(StepResult::Breakpoint(target_va, "target".to_string()));
        }

        result
    }

    /// Run until a specific mnemonic is reached.
    #[must_use]
    pub fn run_to_mnem(&mut self, mnemonics: &[&str]) -> VivUtilsResult<StepResult> {
        self.reset();

        loop {
            let pc = self.get_pc();

            // Check limits
            let limit_check = self.check_limits(pc);
            if !matches!(limit_check, StepResult::Continue) {
                return Ok(limit_check);
            }

            // Parse opcode to check mnemonic
            let op = self.driver.parse_opcode(pc)?;
            if mnemonics.contains(&op.mnem.as_str()) {
                return Ok(StepResult::Breakpoint(pc, "mnemonic".to_string()));
            }

            // Step
            match self.stepi()? {
                StepResult::Continue | StepResult::SteppedInto(_) | StepResult::SteppedOver => {
                    continue
                }
                result => return Ok(result),
            }
        }
    }
}

/// Full coverage emulator driver.
///
/// Attempts to explore all code paths from a given entry.
/// It explores all branches encountered (though it doesn't follow calls).
/// Each instruction should be emulated once.
pub struct FullCoverageDriver<E: CpuEmulator> {
    /// Base driver.
    driver: EmulatorDriver<E>,
    /// Addresses that have been visited.
    visited: HashSet<Address>,
    /// Queue of full VM snapshots (CPU + memory) to explore.
    /// Uses `Box<dyn Any>` for backend-agnostic snapshot storage.
    /// This matches Python's `getEmuSnap()`/`setEmuSnap()` which captures full state.
    queue: VecDeque<Box<dyn Any>>,
    /// Maximum instructions per path.
    max_insn: usize,
    /// Maximum BFS queue depth to prevent memory exhaustion.
    max_queue_depth: usize,
}

/// Default maximum BFS queue depth for the full coverage driver.
const DEFAULT_MAX_QUEUE_DEPTH: usize = 100_000;

impl<E: CpuEmulator> FullCoverageDriver<E> {
    /// Create a new full coverage driver.
    pub fn new(emu: E) -> Self {
        Self {
            driver: EmulatorDriver::new(emu),
            visited: HashSet::new(),
            queue: VecDeque::new(),
            max_insn: 10000,
            max_queue_depth: DEFAULT_MAX_QUEUE_DEPTH,
        }
    }

    /// Set maximum instructions per path.
    pub fn set_max_insn(&mut self, max: usize) {
        self.max_insn = max;
    }

    /// Set maximum BFS queue depth.
    pub fn set_max_queue_depth(&mut self, max: usize) {
        self.max_queue_depth = max;
    }

    /// Get reference to the base driver.
    pub fn driver(&self) -> &EmulatorDriver<E> {
        &self.driver
    }

    /// Get mutable reference to the base driver.
    pub fn driver_mut(&mut self) -> &mut EmulatorDriver<E> {
        &mut self.driver
    }

    /// Get reference to the emulator.
    pub fn emu(&self) -> &E {
        self.driver.emu()
    }

    /// Get mutable reference to the emulator.
    pub fn emu_mut(&mut self) -> &mut E {
        self.driver.emu_mut()
    }

    /// Consume the driver and return the emulator.
    pub fn into_inner(self) -> E {
        self.driver.into_inner()
    }

    /// Add a monitor.
    pub fn add_monitor(&mut self, monitor: impl Monitor + 'static) {
        self.driver.add_monitor(monitor);
    }

    /// Add a hook.
    pub fn add_hook(&mut self, hook: impl Hook + 'static) {
        self.driver.add_hook(hook);
    }

    /// Create an EmulatorContext for monitor callbacks.
    fn create_context(&self) -> EmulatorContext {
        self.driver.create_context()
    }

    /// Get program counter.
    pub fn get_pc(&self) -> Address {
        self.driver.get_pc()
    }

    /// Set program counter.
    #[must_use]
    pub fn set_pc(&mut self, pc: Address) -> VivUtilsResult<()> {
        self.driver.set_pc(pc)
    }

    /// Check if an address has been visited.
    pub fn is_visited(&self, addr: Address) -> bool {
        self.visited.contains(&addr)
    }

    /// Mark an address as visited.
    pub fn mark_visited(&mut self, addr: Address) {
        self.visited.insert(addr);
    }

    /// Get the number of visited addresses.
    pub fn visited_count(&self) -> usize {
        self.visited.len()
    }

    /// Reset exploration state.
    pub fn reset(&mut self) {
        self.visited.clear();
        self.queue.clear();
    }

    /// Create a full VM snapshot (CPU + memory).
    ///
    /// This matches Python's `emu.getEmuSnap()` which captures complete state,
    /// ensuring correct state isolation between BFS branches.
    fn get_snapshot(&mut self) -> Box<dyn Any> {
        self.driver.emu_mut().create_snapshot()
    }

    /// Restore full VM state from a snapshot.
    ///
    /// This matches Python's `emu.setEmuSnap()`.
    fn restore_snapshot(&mut self, snap: &dyn Any) {
        self.driver.emu_mut().restore_snapshot(snap);
    }

    /// Check if opcode is conditional.
    fn is_conditional(op: &Opcode) -> bool {
        op.is_branch() && op.is_conditional()
    }

    /// Get branch targets from opcode.
    ///
    /// Matches Python's FullCoverageEmulatorDriver.get_branches():
    /// 1. If jump table: enumerate all targets from workspace xrefs
    /// 2. If conditional branch: get all branch targets (taken + not-taken)
    /// 3. Otherwise: get non-deref branch targets
    fn get_branches(&self, op: &Opcode) -> Vec<Address> {
        if !op.is_branch() {
            return Vec::new();
        }

        // Check for jump table (switch/case) via workspace xrefs
        let xrefs = self.get_xrefs_from_workspace(op.va);
        if self.is_table_branch(op) && !xrefs.is_empty() {
            tracing::trace!(
                "[fullcov] get_branches: pc={:#x}, table_targets={:?}",
                op.va,
                xrefs
            );
            return xrefs;
        }

        // For conditional branches, get all targets (taken + not-taken)
        if Self::is_conditional(op) {
            let mut branches = Vec::new();
            for (target, _flags) in op.get_branches() {
                if let Some(va) = target {
                    branches.push(va);
                }
            }
            tracing::trace!(
                "[fullcov] get_branches: pc={:#x}, conditional_targets={:?}",
                op.va,
                branches
            );
            return branches;
        }

        // For unconditional branches, skip deref targets (indirect through memory)
        use vivisect_rs::constants::BranchFlags;
        let mut branches = Vec::new();
        for (target, flags) in op.get_branches() {
            if flags.contains(BranchFlags::DEREF) {
                continue;
            }
            if let Some(va) = target {
                branches.push(va);
            }
        }
        tracing::trace!(
            "[fullcov] get_branches: pc={:#x}, targets={:?}",
            op.va,
            branches
        );
        branches
    }

    /// Step one instruction with full error handling.
    fn step_with_handling(&mut self) -> StepOutcome {
        let pc = self.driver.get_pc();
        tracing::trace!("[fullcov] step_with_handling: pc={:#x}", pc);

        // Try to parse the opcode
        let op = match self.driver.parse_opcode(pc) {
            Ok(op) => op,
            Err(e) => {
                tracing::debug!("Failed to parse opcode at {:#x}: {}", pc, e);
                return StepOutcome::Invalid;
            }
        };

        // Check for alignment bytes (INT3 = 0xCC)
        if op.mnem == "int3" || op.mnem == "int" {
            tracing::debug!("Hit alignment/int instruction at {:#x}", pc);
            return StepOutcome::Alignment;
        }

        // Call prehooks
        match self.driver.call_prehooks(&op) {
            MonitorResult::Stop | MonitorResult::Breakpoint => {
                return StepOutcome::Stopped;
            }
            _ => {}
        }

        let branches = self.get_branches(&op);

        // Handle instruction with error recovery
        let exec_result = if EmulatorDriver::<E>::is_call(&op) {
            self.driver
                .handle_call(&op, true)
                .map(|stepped_in| !stepped_in)
        } else if EmulatorDriver::<E>::is_jmp(&op) {
            self.driver.handle_jmp(&op, true).map(|followed| !followed)
        } else {
            self.driver.execute_opcode(&op).map(|_| false)
        };

        let skipped = match exec_result {
            Ok(s) => s,
            Err(e) => {
                // Check if this is an unsupported instruction
                let err_msg = e.to_string().to_lowercase();
                if err_msg.contains("unsupported") || err_msg.contains("not implemented") {
                    tracing::debug!(
                        "Unsupported instruction at {:#x}: {} - skipping",
                        pc,
                        op.mnem
                    );
                    return StepOutcome::Unsupported {
                        skip_size: op.size as usize,
                    };
                }
                tracing::debug!("Execution error at {:#x}: {}", pc, e);
                return StepOutcome::Invalid;
            }
        };

        // Call posthooks
        let _end_pc = self.driver.get_pc();
        self.driver.call_posthooks(&op);

        let does_fallthrough = op.falls_through();

        // Check for REP prefix (instruction may stay at same PC)
        let is_rep = op.mnem.starts_with("rep");

        if skipped {
            tracing::trace!(
                "[fullcov] step_result: type=skipped, pc_after={:#x}, falls_through={}",
                self.driver.get_pc(),
                does_fallthrough
            );
            StepOutcome::Ok {
                falls_through: does_fallthrough,
                branches: vec![],
            }
        } else {
            tracing::trace!("[fullcov] step_result: type=executed, pc_after={:#x}, falls_through={}, branches={}", self.driver.get_pc(), does_fallthrough || is_rep, branches.len());
            StepOutcome::Ok {
                falls_through: does_fallthrough || is_rep,
                branches,
            }
        }
    }

    /// Step one instruction, returning fallthrough status and branches.
    fn step(&mut self) -> VivUtilsResult<(bool, Vec<Address>)> {
        match self.step_with_handling() {
            StepOutcome::Ok {
                falls_through,
                branches,
            } => Ok((falls_through, branches)),
            StepOutcome::Unsupported { skip_size } => {
                // Skip the unsupported instruction
                let pc = self.driver.get_pc();
                self.driver.set_pc(pc + skip_size as u64)?;
                Ok((true, vec![])) // Assume fallthrough
            }
            StepOutcome::Invalid | StepOutcome::Alignment | StepOutcome::Stopped => {
                Err(VivUtilsError::InvalidInstruction {
                    address: self.driver.get_pc(),
                })
            }
        }
    }

    /// Run full coverage exploration from a starting address.
    ///
    /// Explores all code paths from the given entry, emulating each instruction once.
    /// Handles edge cases like unsupported instructions, alignment bytes, and REP prefixes.
    #[must_use]
    pub fn run(&mut self, start_va: Address) -> VivUtilsResult<()> {
        tracing::debug!("[fullcov] run: entry={:#x}", start_va);
        self.reset();
        self.driver.set_pc(start_va)?;

        // Initialize queue with starting snapshot
        let snap = self.get_snapshot();
        self.queue.push_back(snap);

        while let Some(snap) = self.queue.pop_front() {
            // Restore full VM state from snapshot
            self.restore_snapshot(&*snap);

            let block_start = self.get_pc();
            tracing::trace!(
                "[fullcov] bfs_step: queue_len={}, visited={}, pc={:#x}",
                self.queue.len(),
                self.visited.len(),
                block_start
            );

            // Skip if already visited
            if self.visited.contains(&block_start) {
                continue;
            }
            self.visited.insert(block_start);

            // Call preblock on monitors
            let mut should_skip_block = false;
            let ctx = self.create_context();
            for mon in &mut self.driver.monitors {
                match mon.preblock(&ctx) {
                    MonitorResult::Stop | MonitorResult::Breakpoint => {
                        should_skip_block = true;
                        break;
                    }
                    _ => {}
                }
            }
            if should_skip_block {
                continue;
            }

            // Explore this block
            let mut insn_count = 0;
            let mut rep_count = 0; // Track REP instruction iterations
            const MAX_REP_COUNT: usize = 1000; // Limit REP iterations

            loop {
                let last_pc = self.get_pc();

                // Check limits
                if insn_count >= self.max_insn {
                    tracing::debug!(
                        "[fullcov] insn_limit: pc={:#x}, count={}",
                        last_pc,
                        insn_count
                    );
                    break;
                }

                self.visited.insert(last_pc);

                // Step with full error handling
                let outcome = self.step_with_handling();

                match outcome {
                    StepOutcome::Ok {
                        falls_through,
                        branches,
                    } => {
                        insn_count += 1;

                        // Handle branches
                        if !branches.is_empty() {
                            let base_snap = self.get_snapshot();
                            for branch in &branches {
                                if !self.visited.contains(branch) {
                                    if self.queue.len() >= self.max_queue_depth {
                                        tracing::warn!(
                                            "[fullcov] queue depth limit ({}) reached, dropping branch {:#x}",
                                            self.max_queue_depth,
                                            branch
                                        );
                                        continue;
                                    }
                                    self.driver.set_pc(*branch).ok();
                                    let branch_snap = self.get_snapshot();
                                    self.queue.push_back(branch_snap);
                                    tracing::trace!(
                                        "[fullcov] queue_branch: target={:#x}, queue_len={}",
                                        branch,
                                        self.queue.len()
                                    );
                                    self.restore_snapshot(&*base_snap);
                                }
                            }

                            // Call postblock on monitors
                            let ctx = self.create_context();
                            for mon in &mut self.driver.monitors {
                                mon.postblock(&ctx, last_pc);
                            }

                            break;
                        }

                        if falls_through {
                            let next_pc = self.get_pc();

                            // Handle REP instructions (PC stays same)
                            if next_pc == last_pc {
                                rep_count += 1;
                                if rep_count >= MAX_REP_COUNT {
                                    tracing::debug!("Max REP iterations at {:#x}", last_pc);
                                    // Skip past the REP instruction
                                    if let Ok(op) = self.driver.parse_opcode(last_pc) {
                                        let _ = self.driver.set_pc(last_pc + op.size as u64);
                                    }
                                    break;
                                }
                                continue;
                            }
                            rep_count = 0;

                            if self.visited.contains(&next_pc) {
                                // Already explored this path (overlapping block)
                                let ctx = self.create_context();
                                for mon in &mut self.driver.monitors {
                                    mon.postblock(&ctx, last_pc);
                                }
                                break;
                            }
                        } else {
                            // No fallthrough (ret, unconditional jmp, etc.)
                            let ctx = self.create_context();
                            for mon in &mut self.driver.monitors {
                                mon.postblock(&ctx, last_pc);
                            }
                            break;
                        }
                    }

                    StepOutcome::Unsupported { skip_size } => {
                        // Skip unsupported instruction and continue
                        tracing::debug!(
                            "Skipping unsupported instruction at {:#x} (size {})",
                            last_pc,
                            skip_size
                        );
                        let _ = self.driver.set_pc(last_pc + skip_size as u64);
                        insn_count += 1;
                        continue;
                    }

                    StepOutcome::Invalid => {
                        // Invalid instruction - stop this path
                        tracing::debug!("Invalid instruction at {:#x}", last_pc);
                        let ctx = self.create_context();
                        for mon in &mut self.driver.monitors {
                            mon.postblock(&ctx, last_pc);
                        }
                        break;
                    }

                    StepOutcome::Alignment => {
                        // Hit alignment bytes (CC/INT3) - stop this path
                        tracing::debug!("Hit alignment bytes at {:#x}", last_pc);
                        let ctx = self.create_context();
                        for mon in &mut self.driver.monitors {
                            mon.postblock(&ctx, last_pc);
                        }
                        break;
                    }

                    StepOutcome::Stopped => {
                        // Monitor/hook stopped execution
                        tracing::debug!("Execution stopped at {:#x}", last_pc);
                        let ctx = self.create_context();
                        for mon in &mut self.driver.monitors {
                            mon.postblock(&ctx, last_pc);
                        }
                        break;
                    }
                }
            }
        }

        Ok(())
    }

    /// Get xrefs from the workspace for jump table detection.
    fn get_xrefs_from_workspace(&self, va: Address) -> Vec<Address> {
        use vivisect_rs::constants::RefType;

        if let Some(ref ws) = self.driver.workspace {
            ws.get_xrefs_from(va)
                .into_iter()
                .filter(|(_, ref_type)| *ref_type == RefType::Code)
                .map(|(target, _)| target)
                .collect()
        } else {
            Vec::new()
        }
    }

    /// Check if an instruction is a jump table branch.
    fn is_table_branch(&self, op: &Opcode) -> bool {
        use vivisect_rs::constants::BranchFlags;
        // Check if any branch has the TABLE flag
        for (_target, flags) in op.get_branches() {
            if flags.contains(BranchFlags::TABLE) {
                return true;
            }
        }
        false
    }
}

/// Single path emulator driver.
///
/// Emulates the first path found to a target VA.
/// Path is brute-forced via the full coverage emulator.
pub struct SinglePathDriver<E: CpuEmulator> {
    /// Full coverage driver for exploration.
    coverage: FullCoverageDriver<E>,
    /// Target address to reach.
    target_va: Option<Address>,
    /// Whether target was reached.
    target_reached: bool,
}

impl<E: CpuEmulator> SinglePathDriver<E> {
    /// Create a new single path driver.
    pub fn new(emu: E) -> Self {
        Self {
            coverage: FullCoverageDriver::new(emu),
            target_va: None,
            target_reached: false,
        }
    }

    /// Set maximum instructions per path.
    pub fn set_max_insn(&mut self, max: usize) {
        self.coverage.set_max_insn(max);
    }

    /// Get reference to the emulator.
    pub fn emu(&self) -> &E {
        self.coverage.emu()
    }

    /// Get mutable reference to the emulator.
    pub fn emu_mut(&mut self) -> &mut E {
        self.coverage.emu_mut()
    }

    /// Consume the driver and return the emulator.
    pub fn into_inner(self) -> E {
        self.coverage.into_inner()
    }

    /// Add a monitor.
    pub fn add_monitor(&mut self, monitor: impl Monitor + 'static) {
        self.coverage.add_monitor(monitor);
    }

    /// Add a hook.
    pub fn add_hook(&mut self, hook: impl Hook + 'static) {
        self.coverage.add_hook(hook);
    }

    /// Get program counter.
    pub fn get_pc(&self) -> Address {
        self.coverage.get_pc()
    }

    /// Check if target was reached.
    pub fn target_reached(&self) -> bool {
        self.target_reached
    }

    /// Run from start_va to target_va.
    ///
    /// Explores paths breadth-first until target is reached.
    /// Uses full register snapshot/restore to preserve state across branches.
    #[must_use]
    pub fn run_to_va(&mut self, start_va: Address, target_va: Address) -> VivUtilsResult<bool> {
        tracing::debug!(
            "[singlepath] run_to_va: target={:#x}, entry={:#x}",
            target_va,
            start_va
        );
        self.target_va = Some(target_va);
        self.target_reached = false;

        self.coverage.reset();
        self.coverage.driver.set_pc(start_va)?;

        // Initialize queue with full state snapshot
        let snap = self.coverage.get_snapshot();
        self.coverage.queue.push_back(snap);

        while let Some(snap) = self.coverage.queue.pop_front() {
            // Restore full VM state from snapshot
            self.coverage.restore_snapshot(&*snap);

            let block_start = self.coverage.get_pc();

            // Check if we reached target
            if block_start == target_va {
                tracing::debug!(
                    "[singlepath] target_found: target={:#x}, paths_explored={}",
                    target_va,
                    self.coverage.visited.len()
                );
                self.target_reached = true;
                return Ok(true);
            }

            // Skip if already visited
            if self.coverage.visited.contains(&block_start) {
                continue;
            }
            self.coverage.visited.insert(block_start);

            // Explore this block
            let mut insn_count = 0;
            loop {
                let last_pc = self.coverage.get_pc();

                // Check if at target
                if last_pc == target_va {
                    tracing::debug!(
                        "[singlepath] target_found: target={:#x}, paths_explored={}",
                        target_va,
                        self.coverage.visited.len()
                    );
                    self.target_reached = true;
                    return Ok(true);
                }

                // Check limits
                if insn_count >= self.coverage.max_insn {
                    break;
                }
                insn_count += 1;

                self.coverage.visited.insert(last_pc);

                // Step
                let (does_fallthrough, branches) = match self.coverage.step() {
                    Ok(r) => r,
                    Err(_e) => {
                        tracing::trace!("Step error at {:#x}: {:?}", last_pc, _e);
                        break;
                    }
                };

                // Check if stepped to target
                if self.coverage.get_pc() == target_va {
                    tracing::debug!(
                        "[singlepath] target_found: target={:#x}, paths_explored={}",
                        target_va,
                        self.coverage.visited.len()
                    );
                    self.target_reached = true;
                    return Ok(true);
                }

                // Handle branches
                if !branches.is_empty() {
                    let base_snap = self.coverage.get_snapshot();
                    for branch in &branches {
                        if !self.coverage.visited.contains(branch) {
                            self.coverage.driver.set_pc(*branch).ok();
                            let branch_snap = self.coverage.get_snapshot();
                            self.coverage.queue.push_back(branch_snap);
                            tracing::trace!(
                                "[singlepath] queue_branch: target={:#x}, queue_len={}",
                                branch,
                                self.coverage.queue.len()
                            );
                            self.coverage.restore_snapshot(&*base_snap);
                        }
                    }
                    break;
                }

                if does_fallthrough {
                    let next_pc = self.coverage.get_pc();
                    if self.coverage.visited.contains(&next_pc) {
                        break;
                    }
                } else {
                    break;
                }
            }
        }

        tracing::debug!(
            "[singlepath] target_not_found: target={:#x}, paths_explored={}",
            target_va,
            self.coverage.visited.len()
        );
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_step_result_variants() {
        // Test that all StepResult variants are constructable
        let _continue = StepResult::Continue;
        let _stepped_into = StepResult::SteppedInto(0x401000);
        let _stepped_over = StepResult::SteppedOver;
        let _returned = StepResult::Returned;
        let _breakpoint = StepResult::Breakpoint(0x402000, "test".to_string());
        let _max_insn = StepResult::MaxInsn(1000);
        let _max_hit = StepResult::MaxHit(0x403000, 10);
        let _stopped = StepResult::Stopped("reason".to_string());
        let _fault = StepResult::MemoryFault(0x404000);
    }

    #[test]
    fn test_step_outcome_variants() {
        // Test StepOutcome variants
        let _ok = StepOutcome::Ok {
            falls_through: true,
            branches: vec![0x401000],
        };
        let _unsupported = StepOutcome::Unsupported { skip_size: 5 };
        let _invalid = StepOutcome::Invalid;
        let _alignment = StepOutcome::Alignment;
        let _stopped = StepOutcome::Stopped;
    }

    #[test]
    fn test_emulator_snapshot_new() {
        let snap = EmulatorSnapshot::new(0x401000, 0x7FFE0000);
        assert_eq!(snap.pc, 0x401000);
        assert_eq!(snap.sp, 0x7FFE0000);
        assert!(snap.registers.is_empty());
        assert!(snap.memory_deltas.is_empty());
    }

    #[test]
    fn test_emulator_snapshot_add_delta() {
        let mut snap = EmulatorSnapshot::new(0x401000, 0x7FFE0000);
        snap.add_memory_delta(0x500000, vec![0x90, 0x90, 0x90]);

        assert_eq!(snap.memory_deltas.len(), 1);
        assert_eq!(snap.memory_deltas[0].0, 0x500000);
        assert_eq!(snap.memory_deltas[0].1, vec![0x90, 0x90, 0x90]);
    }

    #[test]
    fn test_emulator_snapshot_registers() {
        let mut snap = EmulatorSnapshot::new(0x401000, 0x7FFE0000);
        snap.registers.insert("RAX".to_string(), 0x1234);
        snap.registers.insert("RBX".to_string(), 0x5678);

        assert_eq!(snap.registers.get("RAX"), Some(&0x1234));
        assert_eq!(snap.registers.get("RBX"), Some(&0x5678));
        assert_eq!(snap.registers.get("RCX"), None);
    }

    #[test]
    fn test_breakpoint_set() {
        let mut breakpoints: HashSet<Address> = HashSet::new();
        breakpoints.insert(0x401000);
        breakpoints.insert(0x401010);
        breakpoints.insert(0x401020);

        assert!(breakpoints.contains(&0x401000));
        assert!(!breakpoints.contains(&0x401030));

        breakpoints.remove(&0x401010);
        assert!(!breakpoints.contains(&0x401010));
    }

    #[test]
    fn test_hit_counter() {
        let mut hit_counter: HashMap<Address, usize> = HashMap::new();

        // Increment hits
        *hit_counter.entry(0x401000).or_insert(0) += 1;
        *hit_counter.entry(0x401000).or_insert(0) += 1;
        *hit_counter.entry(0x401010).or_insert(0) += 1;

        assert_eq!(hit_counter.get(&0x401000), Some(&2));
        assert_eq!(hit_counter.get(&0x401010), Some(&1));
        assert_eq!(hit_counter.get(&0x401020), None);
    }

    #[test]
    fn test_visited_set() {
        let mut visited: HashSet<Address> = HashSet::new();

        assert!(!visited.contains(&0x401000));
        visited.insert(0x401000);
        assert!(visited.contains(&0x401000));

        // Second insert returns false
        assert!(!visited.insert(0x401000));
    }

    #[test]
    fn test_exploration_queue() {
        let mut queue: VecDeque<EmulatorSnapshot> = VecDeque::new();

        queue.push_back(EmulatorSnapshot::new(0x401000, 0x7FFE0000));
        queue.push_back(EmulatorSnapshot::new(0x401010, 0x7FFDFF00));

        assert_eq!(queue.len(), 2);

        let first = queue.pop_front().unwrap();
        assert_eq!(first.pc, 0x401000);

        let second = queue.pop_front().unwrap();
        assert_eq!(second.pc, 0x401010);

        assert!(queue.is_empty());
    }
}
