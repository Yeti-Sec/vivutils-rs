//! Calling convention support for emulator drivers.
//!
//! This module provides abstractions for handling different calling conventions
//! when intercepting and returning from function calls during emulation.

use crate::error::{VivUtilsError, VivUtilsResult};
use vivisect_rs::emulator::CpuEmulator;

/// Extension trait for checking 64-bit mode.
trait Is64Bit {
    fn is_64bit(&self) -> bool;
}

impl<E: CpuEmulator> Is64Bit for E {
    fn is_64bit(&self) -> bool {
        self.pointer_size() == 8
    }
}

/// Calling convention handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallingConvention {
    /// Standard call (callee cleans stack).
    #[default]
    Stdcall,
    /// C declaration call (caller cleans stack).
    Cdecl,
    /// This call (uses ECX for this pointer).
    Thiscall,
    /// Fast call (uses ECX and EDX for first two args).
    Fastcall,
    /// Microsoft x64 calling convention.
    MsX64,
    /// System V AMD64 ABI.
    SysVAmd64,
}

impl CallingConvention {
    /// Parse a calling convention from a name string, normalizing known aliases
    /// to a canonical convention.
    ///
    /// Recognizes the authoritative names emitted by `vivisect-rs`
    /// (`CallingConvention::as_str`), including the Microsoft x64 spelling
    /// **`ms64call`** which the previous implementation missed — silently
    /// falling back to `stdcall` and thereby interpreting a 64-bit call with a
    /// 32-bit ABI (review finding #2).
    ///
    /// An unrecognized name is an explicit error, never a silent default
    /// (review finding #8 / regression policy).
    pub fn try_from_name(s: &str) -> VivUtilsResult<Self> {
        let conv = match s.to_lowercase().as_str() {
            "stdcall" | "__stdcall" => CallingConvention::Stdcall,
            "cdecl" | "__cdecl" | "cdeclcall" => CallingConvention::Cdecl,
            "thiscall" | "__thiscall" => CallingConvention::Thiscall,
            // vivisect canonical: "msfastcall"/"bfastcall"; plus common aliases.
            "fastcall" | "__fastcall" | "msfastcall" | "bfastcall" => CallingConvention::Fastcall,
            // vivisect canonical: "ms64call". Aliases retained for robustness.
            "ms64call" | "msx64call" | "msx64" | "ms_x64" | "win64" => CallingConvention::MsX64,
            // vivisect canonical: "sysv64". Aliases retained.
            "sysv64" | "sysvamd64" | "sysv" | "linux64" => CallingConvention::SysVAmd64,
            _ => {
                return Err(VivUtilsError::UnknownCallingConvention {
                    name: s.to_string(),
                })
            }
        };
        Ok(conv)
    }

    /// Get function arguments from the emulator state.
    ///
    /// Returns the argument values based on the calling convention.
    #[must_use]
    pub fn get_call_args<E: CpuEmulator>(
        &self,
        emu: &mut E,
        argc: usize,
    ) -> VivUtilsResult<Vec<u64>> {
        let ptr_size = emu.pointer_size();
        let mut args = Vec::with_capacity(argc);

        match self {
            CallingConvention::MsX64 => {
                // First 4 args in RCX, RDX, R8, R9
                // Rest on stack after shadow space
                let reg_args = ["RCX", "RDX", "R8", "R9"];
                for i in 0..argc {
                    if i < 4 {
                        let val =
                            emu.read_register(reg_args[i])
                                .map_err(|e| VivUtilsError::Other {
                                    message: format!("Failed to read {}: {}", reg_args[i], e),
                                })?;
                        args.push(val);
                    } else {
                        // Stack args start at RSP + 0x28 (return addr + shadow space)
                        let sp = emu.get_sp();
                        let stack_offset = 0x28 + ((i - 4) * 8) as u64;
                        let val = read_stack_value(emu, sp + stack_offset, 8)?;
                        args.push(val);
                    }
                }
            }
            CallingConvention::SysVAmd64 => {
                // First 6 args in RDI, RSI, RDX, RCX, R8, R9
                // Rest on stack
                let reg_args = ["RDI", "RSI", "RDX", "RCX", "R8", "R9"];
                for i in 0..argc {
                    if i < 6 {
                        let val =
                            emu.read_register(reg_args[i])
                                .map_err(|e| VivUtilsError::Other {
                                    message: format!("Failed to read {}: {}", reg_args[i], e),
                                })?;
                        args.push(val);
                    } else {
                        let sp = emu.get_sp();
                        let stack_offset = 8 + ((i - 6) * 8) as u64; // Skip return address
                        let val = read_stack_value(emu, sp + stack_offset, 8)?;
                        args.push(val);
                    }
                }
            }
            CallingConvention::Fastcall => {
                // First 2 args in ECX, EDX
                // Rest on stack
                for i in 0..argc {
                    if i == 0 {
                        let val = emu.read_register("ECX").map_err(|e| VivUtilsError::Other {
                            message: format!("Failed to read ECX: {}", e),
                        })?;
                        args.push(val & 0xFFFFFFFF);
                    } else if i == 1 {
                        let val = emu.read_register("EDX").map_err(|e| VivUtilsError::Other {
                            message: format!("Failed to read EDX: {}", e),
                        })?;
                        args.push(val & 0xFFFFFFFF);
                    } else {
                        let sp = emu.get_sp();
                        let stack_offset = ptr_size as u64 + ((i - 2) * ptr_size) as u64;
                        let val = read_stack_value(emu, sp + stack_offset, ptr_size)?;
                        args.push(val);
                    }
                }
            }
            CallingConvention::Thiscall => {
                // First arg (this) in ECX
                // Rest on stack
                for i in 0..argc {
                    if i == 0 {
                        let val = emu.read_register("ECX").map_err(|e| VivUtilsError::Other {
                            message: format!("Failed to read ECX: {}", e),
                        })?;
                        args.push(val & 0xFFFFFFFF);
                    } else {
                        let sp = emu.get_sp();
                        let stack_offset = ptr_size as u64 + ((i - 1) * ptr_size) as u64;
                        let val = read_stack_value(emu, sp + stack_offset, ptr_size)?;
                        args.push(val);
                    }
                }
            }
            CallingConvention::Cdecl | CallingConvention::Stdcall => {
                // All args on stack
                let sp = emu.get_sp();
                for i in 0..argc {
                    let stack_offset = ptr_size as u64 + (i * ptr_size) as u64; // Skip return addr
                    let val = read_stack_value(emu, sp + stack_offset, ptr_size)?;
                    args.push(val);
                }
            }
        }

        Ok(args)
    }

    /// Execute a call return: clean up stack and set return value.
    ///
    /// This handles:
    /// - Setting the return value (EAX/RAX)
    /// - Cleaning up the stack based on calling convention
    /// - Jumping to the return address
    #[must_use]
    pub fn exec_call_return<E: CpuEmulator>(
        &self,
        emu: &mut E,
        ret_val: u64,
        argc: usize,
    ) -> VivUtilsResult<()> {
        let ptr_size = emu.pointer_size();
        let is_64bit = ptr_size == 8;

        // Set return value
        let ret_reg = if is_64bit { "RAX" } else { "EAX" };
        emu.write_register(ret_reg, ret_val)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to set return value: {}", e),
            })?;

        // Pop return address
        let sp = emu.get_sp();
        let ret_addr = read_stack_value(emu, sp, ptr_size)?;

        // Calculate stack adjustment based on calling convention
        let stack_adjust = match self {
            CallingConvention::Stdcall | CallingConvention::Thiscall => {
                // Callee cleans stack: pop return addr + args
                // For thiscall, ECX arg is not on stack
                let stack_args = match self {
                    CallingConvention::Thiscall => argc.saturating_sub(1),
                    _ => argc,
                };
                ptr_size + stack_args * ptr_size
            }
            CallingConvention::Fastcall => {
                // First 2 args in registers, rest on stack
                // Callee cleans stack for stack args
                let stack_args = argc.saturating_sub(2);
                ptr_size + stack_args * ptr_size
            }
            CallingConvention::Cdecl => {
                // Caller cleans stack, we just pop return address
                ptr_size
            }
            CallingConvention::MsX64 => {
                // Caller cleans stack, pop return address
                // Shadow space is also caller's responsibility
                8
            }
            CallingConvention::SysVAmd64 => {
                // Caller cleans stack, pop return address
                8
            }
        };

        // Adjust stack pointer
        let new_sp = sp + stack_adjust as u64;
        let sp_reg = if is_64bit { "RSP" } else { "ESP" };
        emu.write_register(sp_reg, new_sp)
            .map_err(|e| VivUtilsError::Other {
                message: format!("Failed to adjust stack: {}", e),
            })?;

        // Set program counter to return address
        emu.set_pc(ret_addr).map_err(|e| VivUtilsError::Other {
            message: format!("Failed to set PC: {}", e),
        })?;

        Ok(())
    }

    /// Get the number of register arguments for this convention.
    pub fn register_arg_count(&self) -> usize {
        match self {
            CallingConvention::MsX64 => 4,
            CallingConvention::SysVAmd64 => 6,
            CallingConvention::Fastcall => 2,
            CallingConvention::Thiscall => 1,
            CallingConvention::Cdecl | CallingConvention::Stdcall => 0,
        }
    }

    /// Check if callee cleans the stack.
    pub fn callee_cleans_stack(&self) -> bool {
        match self {
            CallingConvention::Stdcall
            | CallingConvention::Thiscall
            | CallingConvention::Fastcall => true,
            CallingConvention::Cdecl | CallingConvention::MsX64 | CallingConvention::SysVAmd64 => {
                false
            }
        }
    }
}

/// Read a value from the stack.
fn read_stack_value<E: CpuEmulator>(emu: &mut E, addr: u64, size: usize) -> VivUtilsResult<u64> {
    let bytes = emu
        .read_memory(addr, size)
        .map_err(|e| VivUtilsError::Other {
            message: format!("Failed to read stack at {:#x}: {}", addr, e),
        })?;

    let val = match size {
        4 => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as u64,
        8 => u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        _ => {
            return Err(VivUtilsError::Other {
                message: format!("Invalid pointer size: {}", size),
            })
        }
    };

    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_try_from_name_canonical_and_aliases() {
        let ok = |s: &str| CallingConvention::try_from_name(s).unwrap();
        assert_eq!(ok("stdcall"), CallingConvention::Stdcall);
        assert_eq!(ok("__stdcall"), CallingConvention::Stdcall);
        assert_eq!(ok("cdecl"), CallingConvention::Cdecl);
        assert_eq!(ok("__cdecl"), CallingConvention::Cdecl);
        assert_eq!(ok("fastcall"), CallingConvention::Fastcall);
        assert_eq!(ok("msfastcall"), CallingConvention::Fastcall); // vivisect canonical
        assert_eq!(ok("bfastcall"), CallingConvention::Fastcall); // vivisect canonical
        assert_eq!(ok("thiscall"), CallingConvention::Thiscall);
        assert_eq!(ok("sysv64"), CallingConvention::SysVAmd64);
    }

    #[test]
    fn test_try_from_name_recognizes_vivisect_ms64call() {
        // The authoritative vivisect-rs spelling must map to MsX64, not silently
        // to Stdcall (review finding #2).
        assert_eq!(
            CallingConvention::try_from_name("ms64call").unwrap(),
            CallingConvention::MsX64
        );
        assert_eq!(
            CallingConvention::try_from_name("MS64CALL").unwrap(),
            CallingConvention::MsX64
        );
        assert_eq!(
            CallingConvention::try_from_name("msx64call").unwrap(),
            CallingConvention::MsX64
        );
    }

    #[test]
    fn test_try_from_name_unknown_is_error_not_stdcall() {
        // Unknown conventions must error, never silently become stdcall (#8).
        let err = CallingConvention::try_from_name("totally-bogus");
        assert!(matches!(
            err,
            Err(VivUtilsError::UnknownCallingConvention { .. })
        ));
    }

    #[test]
    fn test_register_arg_count() {
        assert_eq!(CallingConvention::Stdcall.register_arg_count(), 0);
        assert_eq!(CallingConvention::Cdecl.register_arg_count(), 0);
        assert_eq!(CallingConvention::Thiscall.register_arg_count(), 1);
        assert_eq!(CallingConvention::Fastcall.register_arg_count(), 2);
        assert_eq!(CallingConvention::MsX64.register_arg_count(), 4);
        assert_eq!(CallingConvention::SysVAmd64.register_arg_count(), 6);
    }

    #[test]
    fn test_callee_cleans_stack() {
        assert!(CallingConvention::Stdcall.callee_cleans_stack());
        assert!(!CallingConvention::Cdecl.callee_cleans_stack());
        assert!(CallingConvention::Thiscall.callee_cleans_stack());
        assert!(!CallingConvention::MsX64.callee_cleans_stack());
    }
}
