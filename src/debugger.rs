//! Debugger convenience wrapper for emulator access.
//!
//! This module provides a high-level wrapper around emulator instances
//! with convenient shortcuts for register access, memory operations,
//! and stack manipulation.
//!
//! # Example
//!
//! ```rust,ignore
//! use vivutils::debugger::Debugger;
//!
//! let mut dbg = Debugger::new(emu);
//!
//! // Register access
//! let pc = dbg.pc();
//! dbg.set_rax(0x1234);
//!
//! // Memory access
//! let dword = dbg.read_dword(0x401000);
//! dbg.write_dword(0x401000, 0xdeadbeef);
//!
//! // Stack operations
//! dbg.push(0x12345678);
//! let val = dbg.pop();
//! ```

use crate::error::{VivUtilsError, VivUtilsResult};
use crate::types::Address;
use vivisect_rs::emulator::CpuEmulator;

/// Debugger wrapper providing convenient access to emulator state.
pub struct Debugger<E: CpuEmulator> {
    /// The underlying emulator.
    emu: E,
}

impl<E: CpuEmulator> Debugger<E> {
    /// Create a new debugger wrapper.
    pub fn new(emu: E) -> Self {
        Self { emu }
    }

    /// Check if 64-bit mode.
    fn is_64bit(&self) -> bool {
        self.emu.pointer_size() == 8
    }

    /// Get reference to the underlying emulator.
    pub fn emu(&self) -> &E {
        &self.emu
    }

    /// Get mutable reference to the underlying emulator.
    pub fn emu_mut(&mut self) -> &mut E {
        &mut self.emu
    }

    /// Consume the debugger and return the emulator.
    pub fn into_inner(self) -> E {
        self.emu
    }

    // ==================== Program Counter ====================

    /// Get the program counter.
    pub fn pc(&self) -> Address {
        self.emu.get_pc()
    }

    /// Alias for pc().
    pub fn program_counter(&self) -> Address {
        self.pc()
    }

    /// Set the program counter.
    #[must_use]
    pub fn set_pc(&mut self, val: Address) -> VivUtilsResult<()> {
        self.emu.set_pc(val).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to set PC: {}", e),
        })
    }

    // ==================== Stack Pointer ====================

    /// Get the stack pointer.
    pub fn sp(&self) -> Address {
        self.emu.get_sp()
    }

    /// Alias for sp().
    pub fn stack_pointer(&self) -> Address {
        self.sp()
    }

    /// Set the stack pointer.
    #[must_use]
    pub fn set_sp(&mut self, val: Address) -> VivUtilsResult<()> {
        let reg = if self.is_64bit() { "RSP" } else { "ESP" };
        self.emu
            .write_register(reg, val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to set SP: {}", e),
            })
    }

    // ==================== Base Pointer ====================

    /// Get the base pointer.
    #[must_use]
    pub fn bp(&mut self) -> VivUtilsResult<u64> {
        let reg = if self.is_64bit() { "RBP" } else { "EBP" };
        self.emu
            .read_register(reg)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read BP: {}", e),
            })
    }

    /// Alias for bp().
    #[must_use]
    pub fn base_pointer(&mut self) -> VivUtilsResult<u64> {
        self.bp()
    }

    /// Set the base pointer.
    #[must_use]
    pub fn set_bp(&mut self, val: u64) -> VivUtilsResult<()> {
        let reg = if self.is_64bit() { "RBP" } else { "EBP" };
        self.emu
            .write_register(reg, val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to set BP: {}", e),
            })
    }

    // ==================== 32-bit Registers ====================

    /// Get EAX register.
    #[must_use]
    pub fn eax(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("EAX")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read EAX: {}", e),
            })
    }

    /// Set EAX register.
    #[must_use]
    pub fn set_eax(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("EAX", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write EAX: {}", e),
            })
    }

    /// Get EBX register.
    #[must_use]
    pub fn ebx(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("EBX")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read EBX: {}", e),
            })
    }

    /// Set EBX register.
    #[must_use]
    pub fn set_ebx(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("EBX", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write EBX: {}", e),
            })
    }

    /// Get ECX register.
    #[must_use]
    pub fn ecx(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("ECX")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read ECX: {}", e),
            })
    }

    /// Set ECX register.
    #[must_use]
    pub fn set_ecx(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("ECX", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write ECX: {}", e),
            })
    }

    /// Get EDX register.
    #[must_use]
    pub fn edx(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("EDX")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read EDX: {}", e),
            })
    }

    /// Set EDX register.
    #[must_use]
    pub fn set_edx(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("EDX", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write EDX: {}", e),
            })
    }

    /// Get ESI register.
    #[must_use]
    pub fn esi(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("ESI")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read ESI: {}", e),
            })
    }

    /// Set ESI register.
    #[must_use]
    pub fn set_esi(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("ESI", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write ESI: {}", e),
            })
    }

    /// Get EDI register.
    #[must_use]
    pub fn edi(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("EDI")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read EDI: {}", e),
            })
    }

    /// Set EDI register.
    #[must_use]
    pub fn set_edi(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("EDI", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write EDI: {}", e),
            })
    }

    /// Get ESP register.
    #[must_use]
    pub fn esp(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("ESP")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read ESP: {}", e),
            })
    }

    /// Set ESP register.
    #[must_use]
    pub fn set_esp(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("ESP", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write ESP: {}", e),
            })
    }

    /// Get EBP register.
    #[must_use]
    pub fn ebp(&mut self) -> VivUtilsResult<u32> {
        self.emu
            .read_register("EBP")
            .map(|v| v as u32)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read EBP: {}", e),
            })
    }

    /// Set EBP register.
    #[must_use]
    pub fn set_ebp(&mut self, val: u32) -> VivUtilsResult<()> {
        self.emu
            .write_register("EBP", val as u64)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write EBP: {}", e),
            })
    }

    // ==================== 64-bit Registers ====================

    /// Get RAX register.
    #[must_use]
    pub fn rax(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RAX")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RAX: {}", e),
            })
    }

    /// Set RAX register.
    #[must_use]
    pub fn set_rax(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RAX", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RAX: {}", e),
            })
    }

    /// Get RBX register.
    #[must_use]
    pub fn rbx(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RBX")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RBX: {}", e),
            })
    }

    /// Set RBX register.
    #[must_use]
    pub fn set_rbx(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RBX", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RBX: {}", e),
            })
    }

    /// Get RCX register.
    #[must_use]
    pub fn rcx(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RCX")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RCX: {}", e),
            })
    }

    /// Set RCX register.
    #[must_use]
    pub fn set_rcx(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RCX", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RCX: {}", e),
            })
    }

    /// Get RDX register.
    #[must_use]
    pub fn rdx(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RDX")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RDX: {}", e),
            })
    }

    /// Set RDX register.
    #[must_use]
    pub fn set_rdx(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RDX", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RDX: {}", e),
            })
    }

    /// Get RSI register.
    #[must_use]
    pub fn rsi(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RSI")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RSI: {}", e),
            })
    }

    /// Set RSI register.
    #[must_use]
    pub fn set_rsi(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RSI", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RSI: {}", e),
            })
    }

    /// Get RDI register.
    #[must_use]
    pub fn rdi(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RDI")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RDI: {}", e),
            })
    }

    /// Set RDI register.
    #[must_use]
    pub fn set_rdi(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RDI", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RDI: {}", e),
            })
    }

    /// Get RSP register.
    #[must_use]
    pub fn rsp(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RSP")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RSP: {}", e),
            })
    }

    /// Set RSP register.
    #[must_use]
    pub fn set_rsp(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RSP", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RSP: {}", e),
            })
    }

    /// Get RBP register.
    #[must_use]
    pub fn rbp(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("RBP")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read RBP: {}", e),
            })
    }

    /// Set RBP register.
    #[must_use]
    pub fn set_rbp(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("RBP", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write RBP: {}", e),
            })
    }

    /// Get R8 register.
    #[must_use]
    pub fn r8(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("R8")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read R8: {}", e),
            })
    }

    /// Set R8 register.
    #[must_use]
    pub fn set_r8(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("R8", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write R8: {}", e),
            })
    }

    /// Get R9 register.
    #[must_use]
    pub fn r9(&mut self) -> VivUtilsResult<u64> {
        self.emu
            .read_register("R9")
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read R9: {}", e),
            })
    }

    /// Set R9 register.
    #[must_use]
    pub fn set_r9(&mut self, val: u64) -> VivUtilsResult<()> {
        self.emu
            .write_register("R9", val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write R9: {}", e),
            })
    }

    // ==================== Memory Operations ====================

    /// Read memory at the given address.
    #[must_use]
    pub fn read_memory(&mut self, va: Address, size: usize) -> VivUtilsResult<Vec<u8>> {
        self.emu
            .read_memory(va, size)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to read memory at {:#x}: {}", va, e),
            })
    }

    /// Write memory at the given address.
    #[must_use]
    pub fn write_memory(&mut self, va: Address, data: &[u8]) -> VivUtilsResult<()> {
        self.emu
            .write_memory(va, data)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to write memory at {:#x}: {}", va, e),
            })
    }

    /// Read a DWORD (4 bytes) from memory.
    #[must_use]
    pub fn read_dword(&mut self, va: Address) -> VivUtilsResult<u32> {
        let bytes = self.read_memory(va, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Write a DWORD (4 bytes) to memory.
    #[must_use]
    pub fn write_dword(&mut self, va: Address, val: u32) -> VivUtilsResult<()> {
        self.write_memory(va, &val.to_le_bytes())
    }

    /// Read a QWORD (8 bytes) from memory.
    #[must_use]
    pub fn read_qword(&mut self, va: Address) -> VivUtilsResult<u64> {
        let bytes = self.read_memory(va, 8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Write a QWORD (8 bytes) to memory.
    #[must_use]
    pub fn write_qword(&mut self, va: Address, val: u64) -> VivUtilsResult<()> {
        self.write_memory(va, &val.to_le_bytes())
    }

    /// Read a pointer-sized value from memory.
    #[must_use]
    pub fn read_pointer(&mut self, va: Address) -> VivUtilsResult<u64> {
        if self.is_64bit() {
            self.read_qword(va)
        } else {
            self.read_dword(va).map(|v| v as u64)
        }
    }

    /// Write a pointer-sized value to memory.
    #[must_use]
    pub fn write_pointer(&mut self, va: Address, val: u64) -> VivUtilsResult<()> {
        if self.is_64bit() {
            self.write_qword(va, val)
        } else {
            self.write_dword(va, val as u32)
        }
    }

    /// Read a null-terminated ASCII string from memory.
    #[must_use]
    pub fn read_ascii(&mut self, va: Address) -> VivUtilsResult<String> {
        tracing::trace!("[debugger] read_ascii: addr={:#x}", va);
        let bytes = self.read_memory(va, 1024)?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8(bytes[..end].to_vec()).map_err(|e| VivUtilsError::Other {
            message: format!("Invalid UTF-8 at {:#x}: {}", va, e),
        })
    }

    /// Read a null-terminated ASCII string with max length.
    #[must_use]
    pub fn read_ascii_n(&mut self, va: Address, max_len: usize) -> VivUtilsResult<String> {
        tracing::trace!(
            "[debugger] read_ascii_n: addr={:#x}, max_len={}",
            va,
            max_len
        );
        let bytes = self.read_memory(va, max_len)?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8(bytes[..end].to_vec()).map_err(|e| VivUtilsError::Other {
            message: format!("Invalid UTF-8 at {:#x}: {}", va, e),
        })
    }

    // ==================== Stack Operations ====================

    /// Get stack value at offset from SP.
    #[must_use]
    pub fn get_stack_value(&mut self, offset: i64) -> VivUtilsResult<u64> {
        let sp = self.sp();
        let addr = if offset >= 0 {
            sp + offset as u64
        } else {
            sp - (-offset) as u64
        };
        self.read_pointer(addr)
    }

    /// Read stack memory at offset from SP.
    #[must_use]
    pub fn read_stack_memory(&mut self, offset: i64, size: usize) -> VivUtilsResult<Vec<u8>> {
        let sp = self.sp();
        let addr = if offset >= 0 {
            sp + offset as u64
        } else {
            sp - (-offset) as u64
        };
        self.read_memory(addr, size)
    }

    /// Read null-terminated string from stack at offset from SP.
    #[must_use]
    pub fn read_stack_string(&mut self, offset: i64) -> VivUtilsResult<String> {
        tracing::trace!("[debugger] read_stack_string: offset={:#x}", offset);
        let sp = self.sp();
        let addr = if offset >= 0 {
            sp + offset as u64
        } else {
            sp - (-offset) as u64
        };
        self.read_ascii(addr)
    }

    /// Pop a value from the stack.
    #[must_use]
    pub fn pop(&mut self) -> VivUtilsResult<u64> {
        let ptr_size = if self.is_64bit() { 8 } else { 4 };
        let sp = self.sp();
        let val = self.read_pointer(sp)?;
        self.set_sp(sp + ptr_size)?;
        Ok(val)
    }

    /// Push a value onto the stack.
    #[must_use]
    pub fn push(&mut self, val: u64) -> VivUtilsResult<()> {
        let ptr_size = if self.is_64bit() { 8 } else { 4 };
        let sp = self.sp();
        let new_sp = sp - ptr_size;
        self.set_sp(new_sp)?;
        self.write_pointer(new_sp, val)
    }

    /// Get the pointer size in bytes.
    pub fn ptr_size(&self) -> usize {
        self.emu.pointer_size()
    }

    /// Check if 64-bit mode (public).
    pub fn is_64bit_mode(&self) -> bool {
        self.is_64bit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tests for Debugger struct layout and method signatures
    // Full tests require a mock emulator implementation

    #[test]
    fn test_debugger_type_exists() {
        // This verifies the struct compiles correctly
        // Actual usage requires an emulator instance
        fn _test_debugger_signature<E: CpuEmulator>(_dbg: Debugger<E>) {
            // Just testing the type signature compiles
        }
    }

    #[test]
    fn test_pointer_size_constants() {
        // 32-bit mode has 4-byte pointers
        let ptr_size_32 = 4usize;
        // 64-bit mode has 8-byte pointers
        let ptr_size_64 = 8usize;

        assert_eq!(ptr_size_32, 4);
        assert_eq!(ptr_size_64, 8);
    }

    #[test]
    fn test_stack_offset_calculation() {
        // Test the offset calculation logic
        let sp: u64 = 0x7FFE0000;
        let positive_offset: i64 = 0x10;
        let negative_offset: i64 = -0x10;

        let addr_positive = sp + positive_offset as u64;
        let addr_negative = sp - (-negative_offset) as u64;

        assert_eq!(addr_positive, 0x7FFE0010);
        assert_eq!(addr_negative, 0x7FFDFFF0);
    }

    #[test]
    fn test_dword_byte_conversion() {
        let val: u32 = 0xDEADBEEF;
        let bytes = val.to_le_bytes();
        let restored = u32::from_le_bytes(bytes);
        assert_eq!(val, restored);
    }

    #[test]
    fn test_qword_byte_conversion() {
        let val: u64 = 0xDEADBEEFCAFEBABE;
        let bytes = val.to_le_bytes();
        let restored = u64::from_le_bytes(bytes);
        assert_eq!(val, restored);
    }
}
