//! Workspace-integrated emulator.
//!
//! Provides a high-level emulator that loads binary data from a VivWorkspace
//! and supports function emulation with API hooks.

use vivisect_rs::core::VivWorkspace;
use vivisect_rs::emulator::{CpuEmulator, IcicleEmulator, MemoryPermissions, StopReason};
use vivisect_rs::envi::archs::{X86Disassembler, X86Mode};
use vivisect_rs::envi::Opcode;
use vivisect_rs::Architecture;

use super::hooks::Hook;
use super::monitor::{EmulatorContext, Monitor, MonitorResult};
use crate::error::{VivUtilsError, VivUtilsResult};
use crate::types::Address;

/// Convert a workspace memory-region permission set into the emulator's
/// permission type, preserving the loader-recorded read/write/exec bits
/// (review finding #11 — no segment-name guessing).
fn region_perms(p: vivisect_rs::constants::MemoryPermissions) -> MemoryPermissions {
    use vivisect_rs::constants::MemoryPermissions as C;
    MemoryPermissions {
        read: p.contains(C::READ),
        write: p.contains(C::WRITE),
        exec: p.contains(C::EXEC),
    }
}

/// A workspace-integrated emulator.
///
/// This emulator loads binary data from a VivWorkspace and provides
/// high-level function emulation capabilities.
pub struct WorkspaceEmulator {
    /// The underlying CPU emulator.
    emu: IcicleEmulator,
    /// Disassembler for opcode extraction.
    disasm: X86Disassembler,
    /// Whether this is 64-bit mode.
    is_64bit: bool,
    /// Monitors for execution callbacks.
    monitors: Vec<Box<dyn Monitor>>,
    /// Hooks for API interception.
    hooks: Vec<Box<dyn Hook>>,
    /// Maximum instructions to execute.
    max_insn: u64,
    /// Maximum hits per address.
    max_hit: u64,
    /// Hit counter per address.
    hit_counter: std::collections::HashMap<Address, u64>,
    /// Total instruction count.
    insn_counter: u64,
    /// Initial stack pointer (captured at function entry for context).
    init_sp: u64,
}

impl WorkspaceEmulator {
    /// Create a new workspace emulator from a VivWorkspace.
    pub fn from_workspace(workspace: &VivWorkspace) -> VivUtilsResult<Self> {
        // Get architecture from workspace
        let arch = workspace.architecture();
        tracing::debug!("[wemu] from_workspace: arch={:?}", arch);

        // Determine mode and create disassembler
        let (disasm, is_64bit) = match arch {
            Architecture::Amd64 => (X86Disassembler::new(X86Mode::Mode64), true),
            Architecture::I386 => (X86Disassembler::new(X86Mode::Mode32), false),
            _ => (X86Disassembler::new(X86Mode::Mode32), false), // Default to 32-bit
        };

        // Whether this is a Windows (PE) workspace; only these receive the
        // Windows-specific TEB/PEB process structures below (review finding #11).
        let is_windows = workspace
            .get_files()
            .first()
            .map(|f| matches!(f.format, vivisect_rs::parsers::BinaryFormat::Pe))
            .unwrap_or(false);

        // Create emulator
        let mut emu = IcicleEmulator::new(arch).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to create emulator: {}", e),
        })?;

        // Map from the normalized workspace memory image: the real bytes with
        // the real permissions recorded by the loader (review finding #11).
        //
        // The previous implementation iterated segments, guessed permissions
        // from the segment NAME, and wrote `read_memory(seg.va, seg.size)` bytes
        // — which silently left a region ZEROED whenever that read failed
        // (e.g. a virtual size larger than the mapped bytes).
        for region in workspace.iter_memory_regions() {
            let perms = region_perms(region.permissions);
            tracing::trace!(
                "[wemu] map_region: addr={:#x}, size={:#x}, perms={:?}",
                region.base,
                region.size,
                perms
            );
            emu.map_memory(region.base, region.size, perms)
                .map_err(|e| VivUtilsError::Other {
                    message: format!("Failed to map memory: {}", e),
                })?;
            if !region.data.is_empty() {
                emu.write_memory(region.base, &region.data)
                    .map_err(|e| VivUtilsError::Other {
                        message: format!("Failed to write memory: {}", e),
                    })?;
            }
        }

        // Initialize stack - use appropriate address for architecture
        // Match Python FLOSS: 512KB stack with SP positioned 256KB below the top,
        // leaving room for both stack growth (downward) and argument space (above SP).
        // 64-bit: 1MB stack at high address
        // 32-bit: 512KB stack (matching Python's initStackMemory(0.5*MB))
        let (stack_base, stack_size, sp_offset) = if is_64bit {
            (0x7FFF_FF00_0000_u64, 0x100000_usize, 0x80000_usize) // 1MB stack, SP 512KB below top
        } else {
            (0x7F80_0000_u64, 0x80000_usize, 0x40000_usize) // 512KB stack, SP 256KB below top
        };
        emu.init_stack(stack_base, stack_size)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to initialize stack: {}", e),
            })?;

        // Adjust SP to match Python FLOSS: setStackCounter(getStackCounter() - 0.25*MB)
        // This positions SP in the middle of the stack, leaving room above for reading
        // arguments and below for stack growth.
        let adjusted_sp = emu.get_sp() - sp_offset as u64;
        emu.set_sp(adjusted_sp).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to adjust stack pointer: {}", e),
        })?;

        // Capture initial stack pointer (before TEB setup modifies anything)
        let init_sp = emu.get_sp();

        // Initialize a fake TEB/PEB *only* for Windows (PE) workspaces — many
        // Windows binaries touch gs:[0] (TEB) / fs:[0x30] (PEB) early. Non-Windows
        // workspaces must NOT receive Windows process structures (finding #11).
        if is_windows {
            let teb_base = if is_64bit {
                0x8000_000F_0000_u64 // Match icicle's default GS base
            } else {
                0x7FFD_E000_u64 // Traditional 32-bit TEB address
            };
            let teb_size = 0x2000_usize; // 8KB for TEB+PEB

            // Map TEB region
            emu.map_memory(teb_base, teb_size, MemoryPermissions::READ_WRITE)
                .ok();

            // Initialize basic TEB structure
            // TEB+0x00: SEH chain (NULL)
            // TEB+0x08: Stack base
            // TEB+0x10: Stack limit
            // TEB+0x30/0x60: PEB pointer
            let mut teb_data = vec![0u8; teb_size];
            if is_64bit {
                // TEB+0x08: Stack base (high address)
                teb_data[0x08..0x10]
                    .copy_from_slice(&(stack_base + stack_size as u64).to_le_bytes());
                // TEB+0x10: Stack limit
                teb_data[0x10..0x18].copy_from_slice(&stack_base.to_le_bytes());
                // TEB+0x60: PEB pointer (point to fake PEB at TEB+0x1000)
                let peb_addr = teb_base + 0x1000;
                teb_data[0x60..0x68].copy_from_slice(&peb_addr.to_le_bytes());
            } else {
                // 32-bit TEB
                // TEB+0x04: Stack base
                teb_data[0x04..0x08]
                    .copy_from_slice(&((stack_base + stack_size as u64) as u32).to_le_bytes());
                // TEB+0x08: Stack limit
                teb_data[0x08..0x0C].copy_from_slice(&(stack_base as u32).to_le_bytes());
                // TEB+0x30: PEB pointer
                let peb_addr = teb_base + 0x1000;
                teb_data[0x30..0x34].copy_from_slice(&(peb_addr as u32).to_le_bytes());
            }
            emu.write_memory(teb_base, &teb_data).ok();

            // Set segment register base to point to TEB
            // For x64: GS_OFFSET, for x86: FS_OFFSET
            let seg_reg_name = if is_64bit { "GS_OFFSET" } else { "FS_OFFSET" };
            emu.write_register(seg_reg_name, teb_base).ok();
        } // end if is_windows

        Ok(Self {
            emu,
            disasm,
            is_64bit,
            monitors: Vec::new(),
            hooks: Vec::new(),
            max_insn: u64::MAX,
            max_hit: u64::MAX,
            hit_counter: std::collections::HashMap::new(),
            insn_counter: 0,
            init_sp,
        })
    }

    /// Create a new workspace emulator from pre-loaded segment data.
    ///
    /// This constructor is backend-agnostic — it takes segment metadata and
    /// memory contents directly, without requiring a VivWorkspace reference.
    /// Used by **non-vivisect** backends (e.g. IDA) that lack a vivisect
    /// `MemoryImage` and can only supply names, so permissions are inferred from
    /// the segment name here. The vivisect path is
    /// [`from_workspace`](Self::from_workspace), which maps the authoritative
    /// memory image with real per-region permissions; prefer it whenever a
    /// workspace is available.
    pub fn from_segments(
        arch: Architecture,
        segments: &[(u64, usize, String, Vec<u8>)], // (va, size, name, data)
    ) -> VivUtilsResult<Self> {
        tracing::debug!(
            "[wemu] from_segments: arch={:?}, {} segments",
            arch,
            segments.len()
        );

        let (disasm, is_64bit) = match arch {
            Architecture::Amd64 => (X86Disassembler::new(X86Mode::Mode64), true),
            Architecture::I386 => (X86Disassembler::new(X86Mode::Mode32), false),
            _ => (X86Disassembler::new(X86Mode::Mode32), false),
        };

        let mut emu = IcicleEmulator::new(arch).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to create emulator: {}", e),
        })?;

        for (va, size, name, data) in segments {
            let perms = if name.contains("text") || name.contains("code") {
                MemoryPermissions::READ_EXEC
            } else {
                MemoryPermissions::READ_WRITE
            };

            tracing::trace!(
                "[wemu] map_segment: addr={:#x}, size={:#x}, name={}",
                va,
                size,
                name
            );
            emu.map_memory(*va, *size, perms)
                .map_err(|e| VivUtilsError::Other {
                    message: format!("Failed to map memory: {}", e),
                })?;

            if !data.is_empty() {
                emu.write_memory(*va, data)
                    .map_err(|e| VivUtilsError::Other {
                        message: format!("Failed to write memory: {}", e),
                    })?;
            }
        }

        let (stack_base, stack_size, sp_offset) = if is_64bit {
            (0x7FFF_FF00_0000_u64, 0x100000_usize, 0x80000_usize)
        } else {
            (0x7F80_0000_u64, 0x80000_usize, 0x40000_usize)
        };
        emu.init_stack(stack_base, stack_size)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to initialize stack: {}", e),
            })?;

        let adjusted_sp = emu.get_sp() - sp_offset as u64;
        emu.set_sp(adjusted_sp).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to adjust stack pointer: {}", e),
        })?;

        let init_sp = emu.get_sp();

        let teb_base = if is_64bit {
            0x8000_000F_0000_u64
        } else {
            0x7FFD_E000_u64
        };
        let teb_size = 0x2000_usize;

        emu.map_memory(teb_base, teb_size, MemoryPermissions::READ_WRITE)
            .ok();

        let mut teb_data = vec![0u8; teb_size];
        if is_64bit {
            teb_data[0x08..0x10].copy_from_slice(&(stack_base + stack_size as u64).to_le_bytes());
            teb_data[0x10..0x18].copy_from_slice(&stack_base.to_le_bytes());
            let peb_addr = teb_base + 0x1000;
            teb_data[0x60..0x68].copy_from_slice(&peb_addr.to_le_bytes());
        } else {
            teb_data[0x04..0x08]
                .copy_from_slice(&((stack_base + stack_size as u64) as u32).to_le_bytes());
            teb_data[0x08..0x0C].copy_from_slice(&(stack_base as u32).to_le_bytes());
            let peb_addr = teb_base + 0x1000;
            teb_data[0x30..0x34].copy_from_slice(&(peb_addr as u32).to_le_bytes());
        }
        emu.write_memory(teb_base, &teb_data).ok();

        let seg_reg_name = if is_64bit { "GS_OFFSET" } else { "FS_OFFSET" };
        emu.write_register(seg_reg_name, teb_base).ok();

        Ok(Self {
            emu,
            disasm,
            is_64bit,
            monitors: Vec::new(),
            hooks: Vec::new(),
            max_insn: u64::MAX,
            max_hit: u64::MAX,
            hit_counter: std::collections::HashMap::new(),
            insn_counter: 0,
            init_sp,
        })
    }

    /// Add a monitor.
    pub fn add_monitor(&mut self, monitor: impl Monitor + 'static) {
        self.monitors.push(Box::new(monitor));
    }

    /// Add a hook.
    pub fn add_hook(&mut self, hook: impl Hook + 'static) {
        self.hooks.push(Box::new(hook));
    }

    /// Set maximum instruction count.
    pub fn set_max_insn(&mut self, max: u64) {
        self.max_insn = max;
    }

    /// Set maximum hit count per address.
    pub fn set_max_hit(&mut self, max: u64) {
        self.max_hit = max;
    }

    /// Get instruction count.
    pub fn instruction_count(&self) -> u64 {
        self.insn_counter
    }

    /// Get program counter.
    pub fn get_pc(&self) -> u64 {
        self.emu.get_pc()
    }

    /// Set program counter.
    pub fn set_pc(&mut self, pc: u64) -> VivUtilsResult<()> {
        self.emu.set_pc(pc).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to set PC: {}", e),
        })
    }

    /// Get stack pointer.
    pub fn get_sp(&self) -> u64 {
        self.emu.get_sp()
    }

    /// Get initial stack pointer (captured at emulator creation or set via set_init_sp).
    pub fn get_init_sp(&self) -> u64 {
        self.init_sp
    }

    /// Set initial stack pointer (for context tracking in monitors).
    pub fn set_init_sp(&mut self, init_sp: u64) {
        self.init_sp = init_sp;
    }

    /// Capture current init_sp from current stack pointer.
    /// Call this at function entry to track stack frame.
    pub fn capture_init_sp(&mut self) {
        self.init_sp = self.emu.get_sp();
    }

    /// Create an EmulatorContext for monitor callbacks.
    fn create_context(&mut self, capture_stack: bool, max_stack_size: usize) -> EmulatorContext {
        let pc = self.emu.get_pc();
        let sp = self.emu.get_sp();
        tracing::trace!(
            "[wemu] create_context: pc={:#x}, sp={:#x}, init_sp={:#x}",
            pc,
            sp,
            self.init_sp
        );

        let stack_memory = if capture_stack && max_stack_size > 0 {
            let frame_size = self.init_sp.saturating_sub(sp) as usize;
            let size = frame_size.min(max_stack_size);
            if size > 0 {
                self.emu.read_memory(sp, size).ok()
            } else {
                None
            }
        } else {
            None
        };

        let mut ctx = if let Some(stack) = stack_memory {
            EmulatorContext::with_stack(pc, sp, self.init_sp, stack)
        } else {
            EmulatorContext::new(pc, sp, self.init_sp)
        };

        ctx.insn_count = self.insn_counter;
        ctx
    }

    /// Check if running in 64-bit mode.
    pub fn is_64bit(&self) -> bool {
        self.is_64bit
    }

    /// Get pointer size in bytes.
    pub fn pointer_size(&self) -> usize {
        if self.is_64bit {
            8
        } else {
            4
        }
    }

    /// Set stack pointer.
    pub fn set_sp(&mut self, sp: u64) -> VivUtilsResult<()> {
        self.emu.set_sp(sp).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to set SP: {}", e),
        })
    }

    /// Read a register by name.
    pub fn read_register(&mut self, name: &str) -> VivUtilsResult<u64> {
        self.emu
            .read_register(name)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read register: {}", e),
            })
    }

    /// Write a register by name.
    pub fn write_register(&mut self, name: &str, value: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register(name, value)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write register: {}", e),
            })
    }

    /// Read memory.
    pub fn read_memory(&mut self, addr: u64, size: usize) -> VivUtilsResult<Vec<u8>> {
        self.emu
            .read_memory(addr, size)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read memory: {}", e),
            })
    }

    /// Write memory.
    pub fn write_memory(&mut self, addr: u64, data: &[u8]) -> VivUtilsResult<()> {
        self.emu
            .write_memory(addr, data)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write memory: {}", e),
            })
    }

    /// Push a value onto the stack.
    pub fn push(&mut self, value: u64) -> VivUtilsResult<()> {
        self.emu.push(value).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to push: {}", e),
        })
    }

    /// Pop a value from the stack.
    pub fn pop(&mut self) -> VivUtilsResult<u64> {
        self.emu.pop().map_err(|e| VivUtilsError::Other {
            message: format!("Failed to pop: {}", e),
        })
    }

    /// Add a breakpoint.
    pub fn add_breakpoint(&mut self, addr: u64) -> bool {
        self.emu.add_breakpoint(addr)
    }

    /// Remove a breakpoint.
    pub fn remove_breakpoint(&mut self, addr: u64) -> bool {
        self.emu.remove_breakpoint(addr)
    }

    /// Reset execution counters.
    pub fn reset_counters(&mut self) {
        self.insn_counter = 0;
        self.hit_counter.clear();
    }

    /// Reset emulator state for a new function emulation.
    ///
    /// Resets counters and clears monitors/hooks state.
    pub fn reset(&mut self) -> VivUtilsResult<()> {
        self.reset_counters();
        self.monitors.clear();
        self.hooks.clear();
        Ok(())
    }

    /// Get stack frame memory between current SP and initial SP.
    ///
    /// This is used for stack string extraction to capture the active stack frame.
    pub fn get_stack_frame(
        &mut self,
        init_sp: Address,
        max_size: usize,
    ) -> VivUtilsResult<Vec<u8>> {
        let current_sp = self.get_sp();
        let stack_size = (init_sp.saturating_sub(current_sp)) as usize;
        let size = stack_size.min(max_size);
        tracing::trace!(
            "[wemu] get_stack_frame: sp={:#x}, init_sp={:#x}, frame_size={:#x}",
            current_sp,
            init_sp,
            size
        );

        if size == 0 {
            return Ok(Vec::new());
        }

        self.read_memory(current_sp, size)
    }

    /// Capture emulator snapshot for state saving/restoring.
    ///
    /// Note: Uses the basic capture (PC/SP only) to avoid borrow issues.
    /// For full register capture, use `capture_snapshot_full`.
    pub fn capture_snapshot(&self) -> super::EmulatorSnapshot {
        tracing::trace!(
            "[wemu] capture_snapshot: pc={:#x}, sp={:#x}",
            self.emu.get_pc(),
            self.emu.get_sp()
        );
        super::EmulatorSnapshot::capture(&self.emu, self.is_64bit)
    }

    /// Capture full emulator snapshot including all registers.
    pub fn capture_snapshot_full(&mut self) -> super::EmulatorSnapshot {
        tracing::trace!("[wemu] capture_snapshot_full: pc={:#x}", self.emu.get_pc());
        super::EmulatorSnapshot::capture_full(&mut self.emu, self.is_64bit)
    }

    /// Restore emulator state from a snapshot.
    pub fn restore_snapshot(&mut self, snapshot: &super::EmulatorSnapshot) -> VivUtilsResult<()> {
        tracing::trace!("[wemu] restore_snapshot: pc={:#x}", snapshot.pc);
        snapshot.restore(&mut self.emu)
    }

    /// Create a full snapshot of emulator state (CPU + memory).
    /// This is equivalent to Python's `emu.getEmuSnap()`.
    /// Use this for accurate state capture when emulating decoding functions.
    pub fn create_full_snapshot(&mut self) -> vivisect_rs::emulator::FullEmulatorSnapshot {
        tracing::trace!("[wemu] create_full_snapshot: pc={:#x}", self.emu.get_pc());
        self.emu.create_full_snapshot()
    }

    /// Restore emulator state from a full snapshot.
    /// This is equivalent to Python's `emu.setEmuSnap()`.
    pub fn restore_full_snapshot(
        &mut self,
        snapshot: &vivisect_rs::emulator::FullEmulatorSnapshot,
    ) {
        tracing::trace!(
            "[wemu] restore_full_snapshot: pc_before={:#x}",
            self.emu.get_pc()
        );
        self.emu.restore_full_snapshot(snapshot);
    }

    /// Check if current instruction is a call.
    pub fn is_call_instruction(&mut self) -> bool {
        if let Some(op) = self.get_opcode_at(self.get_pc()) {
            op.mnem.to_lowercase() == "call"
        } else {
            false
        }
    }

    /// Check if current instruction is a return.
    pub fn is_return_instruction(&mut self) -> bool {
        if let Some(op) = self.get_opcode_at(self.get_pc()) {
            op.is_return()
        } else {
            false
        }
    }

    /// Check if current instruction is a stack write (mov to stack).
    pub fn is_stack_write(&mut self) -> bool {
        if let Some(op) = self.get_opcode_at(self.get_pc()) {
            let mnem = op.mnem.to_lowercase();
            if mnem == "mov" || mnem == "push" {
                // Check if destination involves stack pointer
                if let Some(first_oper) = op.opers.first() {
                    let oper_str = format!("{:?}", first_oper);
                    return oper_str.contains("SP") || oper_str.contains("BP");
                }
            }
        }
        false
    }

    /// Check execution limits.
    fn check_limits(&mut self, pc: Address) -> VivUtilsResult<()> {
        tracing::trace!(
            "[wemu] check_limits: insn_count={}, max={}",
            self.insn_counter,
            self.max_insn
        );
        // Check instruction limit
        if self.insn_counter >= self.max_insn {
            return Err(VivUtilsError::MaxInstructionCount {
                count: self.max_insn as usize,
            });
        }

        // Check hit limit
        let hits = self.hit_counter.entry(pc).or_insert(0);
        if *hits >= self.max_hit {
            return Err(VivUtilsError::MaxHitCount {
                address: pc,
                count: self.max_hit as usize,
            });
        }

        self.insn_counter += 1;
        *hits += 1;

        Ok(())
    }

    /// Disassemble instruction at the given address.
    pub fn get_opcode_at(&mut self, pc: Address) -> Option<Opcode> {
        // Read bytes at PC (max instruction length is 15 bytes for x86)
        let bytes = self.emu.read_memory(pc, 15).ok()?;
        self.disasm.disassemble(&bytes, pc).ok()
    }

    /// Execute a single instruction with monitor callbacks.
    pub fn step(&mut self) -> VivUtilsResult<StopReason> {
        let pc = self.get_pc();
        tracing::trace!("[wemu] step: pc_before={:#x}", pc);
        self.check_limits(pc)?;

        // Get opcode for monitor callbacks
        let op = self.get_opcode_at(pc);

        // Determine if any monitor needs stack memory
        let needs_stack = self.monitors.iter().any(|m| m.needs_stack_memory());
        let max_stack = if needs_stack {
            self.monitors
                .iter()
                .map(|m| m.max_stack_capture())
                .max()
                .unwrap_or(0x1000)
        } else {
            0
        };

        // Create context for prehook
        let ctx = self.create_context(needs_stack, max_stack);

        // Call prehook on all monitors
        if let Some(ref op) = op {
            for monitor in &mut self.monitors {
                match monitor.prehook(&ctx, op) {
                    MonitorResult::Stop => {
                        return Ok(StopReason::Breakpoint(pc));
                    }
                    MonitorResult::Breakpoint => {
                        return Ok(StopReason::Breakpoint(pc));
                    }
                    _ => {}
                }
            }
        }

        // Execute the instruction
        let reason = self.emu.step().map_err(|e| VivUtilsError::Other {
            message: format!("Step failed: {}", e),
        })?;
        tracing::trace!(
            "[wemu] step: pc_after={:#x}, result={:?}",
            self.emu.get_pc(),
            reason
        );

        // Create context for posthook (state may have changed)
        let ctx_post = self.create_context(needs_stack, max_stack);

        // Call posthook on all monitors
        if let Some(ref op) = op {
            for monitor in &mut self.monitors {
                if let MonitorResult::Stop = monitor.posthook(&ctx_post, op) {
                    return Ok(StopReason::Breakpoint(self.get_pc()));
                }
            }
        }

        Ok(reason)
    }

    /// Execute a single instruction without monitor callbacks (faster).
    pub fn step_raw(&mut self) -> VivUtilsResult<StopReason> {
        let pc = self.get_pc();
        self.check_limits(pc)?;

        self.emu.step().map_err(|e| VivUtilsError::Other {
            message: format!("Step failed: {}", e),
        })
    }

    /// Execute a single instruction with fault recovery.
    /// If a memory fault occurs and PC doesn't advance, manually advance past the instruction.
    pub fn step_with_fault_recovery(&mut self) -> VivUtilsResult<StopReason> {
        let pc_before = self.get_pc();
        tracing::trace!("[wemu] step_fault_recovery: pc={:#x}", pc_before);

        // Get instruction size before stepping
        let insn_size = if let Some(op) = self.get_opcode_at(pc_before) {
            op.size as u64
        } else {
            1 // Default: skip 1 byte if we can't decode
        };

        let result = self.step();

        if let Ok(StopReason::MemoryFault(fault_addr)) = &result {
            let pc_after = self.get_pc();
            let pc_advanced = pc_after != pc_before;
            tracing::trace!(
                "[wemu] fault_recovery: fault_addr={:#x}, pc_advanced={}",
                fault_addr,
                pc_advanced
            );
            // If PC didn't advance, manually skip the instruction
            if !pc_advanced {
                let _ = self.set_pc(pc_before + insn_size);
            }
        }

        result
    }

    /// Run until stop condition.
    pub fn run(&mut self) -> VivUtilsResult<StopReason> {
        let start_pc = self.get_pc();
        tracing::debug!("[wemu] run: start_pc={:#x}", start_pc);
        self.reset_counters();

        loop {
            let pc = self.get_pc();

            // Check limits
            if let Err(e) = self.check_limits(pc) {
                match &e {
                    VivUtilsError::MaxInstructionCount { .. } => {
                        return Ok(StopReason::StepLimit(self.max_insn));
                    }
                    VivUtilsError::MaxHitCount { address, .. } => {
                        return Ok(StopReason::Breakpoint(*address));
                    }
                    _ => return Err(e),
                }
            }

            // Step one instruction
            let reason = self.emu.step().map_err(|e| VivUtilsError::Other {
                message: format!("Step failed: {}", e),
            })?;

            // Check stop conditions
            match reason {
                StopReason::ReachedTarget => continue,
                other => return Ok(other),
            }
        }
    }

    /// Run until reaching a specific address.
    pub fn run_to(&mut self, target: u64) -> VivUtilsResult<StopReason> {
        tracing::debug!(
            "[wemu] run_to: target={:#x}, start_pc={:#x}",
            target,
            self.get_pc()
        );
        self.reset_counters();
        self.add_breakpoint(target);

        let result = self.run();

        self.remove_breakpoint(target);

        // If we stopped at the target, return success
        if self.get_pc() == target {
            return Ok(StopReason::ReachedTarget);
        }

        result
    }

    /// Emulate a function call.
    ///
    /// Sets up the stack with a return address, sets PC to the function,
    /// and runs until the return address is hit.
    pub fn call_function(&mut self, func_va: u64, args: &[u64]) -> VivUtilsResult<u64> {
        tracing::debug!("[wemu] call_function: func={:#x}, args={:?}", func_va, args);
        // Use a magic return address
        let return_addr = 0xDEAD_BEEF_u64;

        // Push arguments in reverse order (for cdecl/stdcall)
        for &arg in args.iter().rev() {
            self.push(arg)?;
        }

        // Push return address
        self.push(return_addr)?;

        // Set PC to function
        self.set_pc(func_va)?;

        // Add breakpoint at return address
        self.add_breakpoint(return_addr);

        // Run until return
        let result = self.run();

        self.remove_breakpoint(return_addr);

        // Check result
        match result {
            Ok(StopReason::Breakpoint(addr)) if addr == return_addr => {
                // Function returned normally, get return value (RAX/EAX)
                let ptr_size = self.emu.pointer_size();
                let ret_val = if ptr_size == 8 {
                    self.read_register("RAX")?
                } else {
                    self.read_register("EAX")?
                };
                Ok(ret_val)
            }
            Ok(reason) => Err(VivUtilsError::Other {
                message: format!("Function did not return normally: {:?}", reason),
            }),
            Err(e) => Err(e),
        }
    }

    /// Get access to the underlying emulator.
    pub fn inner(&self) -> &IcicleEmulator {
        &self.emu
    }

    /// Get mutable access to the underlying emulator.
    pub fn inner_mut(&mut self) -> &mut IcicleEmulator {
        &mut self.emu
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_perms_preserves_loader_bits_not_names() {
        // The permission conversion carries the loader-recorded r/w/x bits
        // exactly — no segment-name guessing (review finding #11). This is a
        // pure function and needs no emulator, so it runs even where the icicle
        // SLEIGH specs are unavailable.
        use vivisect_rs::constants::MemoryPermissions as C;
        let rx = region_perms(C::RX);
        assert!(rx.read && rx.exec && !rx.write);
        let rw = region_perms(C::RW);
        assert!(rw.read && rw.write && !rw.exec);
        let ro = region_perms(C::READ);
        assert!(ro.read && !ro.write && !ro.exec);
        let rwx = region_perms(C::RWX);
        assert!(rwx.read && rwx.write && rwx.exec);
    }

    /// Create a minimal WorkspaceEmulator for testing by constructing it
    /// directly with a bare IcicleEmulator (no workspace needed).
    fn make_test_emulator() -> Option<WorkspaceEmulator> {
        // Create a 32-bit emulator directly
        let emu = IcicleEmulator::new(Architecture::I386).ok()?;
        let disasm = X86Disassembler::new(X86Mode::Mode32);
        Some(WorkspaceEmulator {
            emu,
            disasm,
            is_64bit: false,
            monitors: Vec::new(),
            hooks: Vec::new(),
            max_insn: u64::MAX,
            max_hit: u64::MAX,
            hit_counter: std::collections::HashMap::new(),
            insn_counter: 0,
            init_sp: 0x7F80_0000,
        })
    }

    #[test]
    fn test_is_64bit() {
        let Some(emu) = make_test_emulator() else {
            eprintln!("Skipping: could not create test emulator");
            return;
        };
        assert!(!emu.is_64bit());
    }

    #[test]
    fn test_pointer_size_32bit() {
        let Some(emu) = make_test_emulator() else {
            return;
        };
        assert_eq!(emu.pointer_size(), 4);
    }

    #[test]
    fn test_pointer_size_64bit() {
        // Construct a 64-bit emulator
        let emu_inner = match IcicleEmulator::new(Architecture::Amd64) {
            Ok(e) => e,
            Err(_) => {
                return;
            }
        };
        let emu = WorkspaceEmulator {
            emu: emu_inner,
            disasm: X86Disassembler::new(X86Mode::Mode64),
            is_64bit: true,
            monitors: Vec::new(),
            hooks: Vec::new(),
            max_insn: u64::MAX,
            max_hit: u64::MAX,
            hit_counter: std::collections::HashMap::new(),
            insn_counter: 0,
            init_sp: 0x7FFF_FF00_0000,
        };
        assert!(emu.is_64bit());
        assert_eq!(emu.pointer_size(), 8);
    }

    #[test]
    fn test_instruction_count_initial() {
        let Some(emu) = make_test_emulator() else {
            return;
        };
        assert_eq!(emu.instruction_count(), 0);
    }

    #[test]
    fn test_set_max_insn() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.set_max_insn(500);
        assert_eq!(emu.max_insn, 500);
    }

    #[test]
    fn test_set_max_hit() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.set_max_hit(10);
        assert_eq!(emu.max_hit, 10);
    }

    #[test]
    fn test_reset_counters() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        // Simulate some counting
        emu.insn_counter = 42;
        emu.hit_counter.insert(0x401000, 5);
        emu.hit_counter.insert(0x401010, 3);

        emu.reset_counters();
        assert_eq!(emu.insn_counter, 0);
        assert!(emu.hit_counter.is_empty());
    }

    #[test]
    fn test_reset_clears_everything() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.insn_counter = 100;
        emu.hit_counter.insert(0x1000, 10);

        emu.reset().unwrap();
        assert_eq!(emu.insn_counter, 0);
        assert!(emu.hit_counter.is_empty());
        assert!(emu.monitors.is_empty());
        assert!(emu.hooks.is_empty());
    }

    #[test]
    fn test_check_limits_increments_counters() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.max_insn = 100;
        emu.max_hit = 10;

        // First call should succeed and increment
        assert!(emu.check_limits(0x401000).is_ok());
        assert_eq!(emu.insn_counter, 1);
        assert_eq!(*emu.hit_counter.get(&0x401000).unwrap(), 1);

        // Second call to same address
        assert!(emu.check_limits(0x401000).is_ok());
        assert_eq!(emu.insn_counter, 2);
        assert_eq!(*emu.hit_counter.get(&0x401000).unwrap(), 2);
    }

    #[test]
    fn test_check_limits_max_insn_exceeded() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.max_insn = 2;
        emu.max_hit = u64::MAX;

        assert!(emu.check_limits(0x1000).is_ok());
        assert!(emu.check_limits(0x2000).is_ok());
        // Third call exceeds limit
        let err = emu.check_limits(0x3000).unwrap_err();
        match err {
            VivUtilsError::MaxInstructionCount { count } => {
                assert_eq!(count, 2);
            }
            _ => panic!("Expected MaxInstructionCount, got {:?}", err),
        }
    }

    #[test]
    fn test_check_limits_max_hit_exceeded() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.max_insn = u64::MAX;
        emu.max_hit = 3;

        let addr = 0x401000;
        // Hit the same address 3 times (should succeed)
        assert!(emu.check_limits(addr).is_ok());
        assert!(emu.check_limits(addr).is_ok());
        assert!(emu.check_limits(addr).is_ok());
        // Fourth hit should fail
        let err = emu.check_limits(addr).unwrap_err();
        match err {
            VivUtilsError::MaxHitCount { address, count } => {
                assert_eq!(address, addr);
                assert_eq!(count, 3);
            }
            _ => panic!("Expected MaxHitCount, got {:?}", err),
        }
    }

    #[test]
    fn test_check_limits_different_addresses() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.max_insn = u64::MAX;
        emu.max_hit = 2;

        // Different addresses each get their own counter
        assert!(emu.check_limits(0x1000).is_ok());
        assert!(emu.check_limits(0x2000).is_ok());
        assert!(emu.check_limits(0x1000).is_ok());
        assert!(emu.check_limits(0x2000).is_ok());
        // Now 0x1000 has 2 hits, next should fail
        let err = emu.check_limits(0x1000).unwrap_err();
        assert!(matches!(err, VivUtilsError::MaxHitCount { .. }));
        // But 0x3000 is fresh
        assert!(emu.check_limits(0x3000).is_ok());
    }

    #[test]
    fn test_get_init_sp() {
        let Some(emu) = make_test_emulator() else {
            return;
        };
        assert_eq!(emu.get_init_sp(), 0x7F80_0000);
    }

    #[test]
    fn test_set_init_sp() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        emu.set_init_sp(0xBEEF_0000);
        assert_eq!(emu.get_init_sp(), 0xBEEF_0000);
    }

    #[test]
    fn test_capture_init_sp() {
        let Some(mut emu) = make_test_emulator() else {
            return;
        };
        let current_sp = emu.get_sp();
        emu.set_init_sp(0); // clear it
        emu.capture_init_sp();
        assert_eq!(emu.get_init_sp(), current_sp);
    }
}
