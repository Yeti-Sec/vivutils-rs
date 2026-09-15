//! Type aliases for vivutils.
//!
//! Provides semantic type aliases for common types used in binary analysis.

/// A virtual address in the analyzed binary.
pub type Address = u64;

/// A data type name (e.g., "int", "char*").
pub type DataType = String;

/// A symbol name.
pub type SymbolName = String;

/// A calling convention name (e.g., "cdecl", "stdcall").
pub type CallingConvention = String;

/// Return type of a function.
pub type ReturnType = DataType;

/// Name of the return value.
pub type ReturnName = String;

/// Function name.
pub type FunctionName = SymbolName;

/// Argument type.
pub type ArgType = DataType;

/// Argument name.
pub type ArgName = SymbolName;

/// A function argument (type, name).
pub type FunctionArg = (ArgType, ArgName);

/// Function API definition.
/// (return_type, return_name, calling_convention, function_name, args)
#[derive(Debug, Clone)]
pub struct FunctionApi {
    /// Return type of the function.
    pub return_type: ReturnType,
    /// Name of the return value.
    pub return_name: ReturnName,
    /// Calling convention (e.g., "cdecl", "stdcall").
    pub calling_convention: Option<CallingConvention>,
    /// Name of the function.
    pub function_name: FunctionName,
    /// Function arguments.
    pub args: Vec<FunctionArg>,
}

impl FunctionApi {
    /// Create a new function API.
    pub fn new(
        return_type: ReturnType,
        return_name: ReturnName,
        calling_convention: Option<CallingConvention>,
        function_name: FunctionName,
        args: Vec<FunctionArg>,
    ) -> Self {
        Self {
            return_type,
            return_name,
            calling_convention,
            function_name,
            args,
        }
    }

    /// Create an unknown API for an address.
    pub fn unknown(address: Address) -> Self {
        Self {
            return_type: "int".to_string(),
            return_name: String::new(),
            calling_convention: None,
            function_name: format!("sub_{:x}", address),
            args: Vec::new(),
        }
    }
}

/// Memory permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryPermissions(pub u8);

impl MemoryPermissions {
    /// Read permission.
    pub const READ: u8 = 1;
    /// Write permission.
    pub const WRITE: u8 = 2;
    /// Execute permission.
    pub const EXEC: u8 = 4;

    /// Read-only.
    pub const R: Self = Self(Self::READ);
    /// Read-write.
    pub const RW: Self = Self(Self::READ | Self::WRITE);
    /// Read-execute.
    pub const RX: Self = Self(Self::READ | Self::EXEC);
    /// Read-write-execute.
    pub const RWX: Self = Self(Self::READ | Self::WRITE | Self::EXEC);

    /// Check if readable.
    pub fn is_readable(&self) -> bool {
        self.0 & Self::READ != 0
    }

    /// Check if writable.
    pub fn is_writable(&self) -> bool {
        self.0 & Self::WRITE != 0
    }

    /// Check if executable.
    pub fn is_executable(&self) -> bool {
        self.0 & Self::EXEC != 0
    }
}

/// Branch flags for instruction analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchFlags(pub u32);

impl BranchFlags {
    /// No special flags.
    pub const NONE: u32 = 0;
    /// Branch is a procedure call.
    pub const PROC: u32 = 1;
    /// Branch target is dereferenced (indirect).
    pub const DEREF: u32 = 2;
    /// Branch is conditional.
    pub const COND: u32 = 4;
    /// Branch is a fall-through.
    pub const FALL: u32 = 8;
    /// Branch target is from a table (switch).
    pub const TABLE: u32 = 16;

    /// Check if this is a procedure call.
    pub fn is_proc(&self) -> bool {
        self.0 & Self::PROC != 0
    }

    /// Check if this is an indirect branch.
    pub fn is_deref(&self) -> bool {
        self.0 & Self::DEREF != 0
    }

    /// Check if this is a conditional branch.
    pub fn is_cond(&self) -> bool {
        self.0 & Self::COND != 0
    }

    /// Check if this is a fall-through.
    pub fn is_fall(&self) -> bool {
        self.0 & Self::FALL != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_permissions() {
        let rw = MemoryPermissions::RW;
        assert!(rw.is_readable());
        assert!(rw.is_writable());
        assert!(!rw.is_executable());

        let rwx = MemoryPermissions::RWX;
        assert!(rwx.is_readable());
        assert!(rwx.is_writable());
        assert!(rwx.is_executable());
    }

    #[test]
    fn test_function_api() {
        let api = FunctionApi::new(
            "int".to_string(),
            "retval".to_string(),
            Some("cdecl".to_string()),
            "main".to_string(),
            vec![("int".to_string(), "argc".to_string())],
        );
        assert_eq!(api.function_name, "main");
        assert_eq!(api.args.len(), 1);
    }
}
