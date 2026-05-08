//! Integration tests for vivutils-rs.
//!
//! These tests verify the functionality of the library components
//! using mock implementations where workspace access is not available.

use vivutils::types::*;
use vivutils::emulator::{
    CallingConvention, Hook, HookResult, MonitorResult,
    MaxInsnMonitor, MaxHitMonitor, BreakpointMonitor, MnemonicMonitor,
    RecordingHook, hook, named_hook,
};
use vivutils::Hexdump;
use vivutils::workspace::{WorkspaceConfig, ShellcodeConfig, SHELLCODE_BASE, VersionCheck};

// ============================================================================
// Type Tests
// ============================================================================

#[test]
fn test_address_type() {
    let addr: Address = 0x401000;
    assert_eq!(addr, 0x401000);
}

#[test]
fn test_function_api_creation() {
    let api = FunctionApi::new(
        "int".to_string(),
        "result".to_string(),
        Some("cdecl".to_string()),
        "test_function".to_string(),
        vec![
            ("int".to_string(), "arg1".to_string()),
            ("char*".to_string(), "arg2".to_string()),
        ],
    );

    assert_eq!(api.return_type, "int");
    assert_eq!(api.function_name, "test_function");
    assert_eq!(api.args.len(), 2);
    assert_eq!(api.calling_convention, Some("cdecl".to_string()));
}

#[test]
fn test_function_api_unknown() {
    let api = FunctionApi::unknown(0x401000);
    assert_eq!(api.function_name, "sub_401000");
    assert!(api.args.is_empty());
}

#[test]
fn test_memory_permissions() {
    let rwx = MemoryPermissions::RWX;
    assert!(rwx.is_readable());
    assert!(rwx.is_writable());
    assert!(rwx.is_executable());

    let rx = MemoryPermissions::RX;
    assert!(rx.is_readable());
    assert!(!rx.is_writable());
    assert!(rx.is_executable());

    let r = MemoryPermissions::R;
    assert!(r.is_readable());
    assert!(!r.is_writable());
    assert!(!r.is_executable());
}

#[test]
fn test_branch_flags() {
    let flags = BranchFlags(BranchFlags::PROC | BranchFlags::COND);
    assert!(flags.is_proc());
    assert!(flags.is_cond());
    assert!(!flags.is_deref());
    assert!(!flags.is_fall());
}

// ============================================================================
// Calling Convention Tests
// ============================================================================

#[test]
fn test_calling_convention_from_name() {
    assert_eq!(CallingConvention::from_name("stdcall"), CallingConvention::Stdcall);
    assert_eq!(CallingConvention::from_name("__stdcall"), CallingConvention::Stdcall);
    assert_eq!(CallingConvention::from_name("cdecl"), CallingConvention::Cdecl);
    assert_eq!(CallingConvention::from_name("__cdecl"), CallingConvention::Cdecl);
    assert_eq!(CallingConvention::from_name("fastcall"), CallingConvention::Fastcall);
    assert_eq!(CallingConvention::from_name("thiscall"), CallingConvention::Thiscall);
    assert_eq!(CallingConvention::from_name("msx64call"), CallingConvention::MsX64);
    assert_eq!(CallingConvention::from_name("sysv64"), CallingConvention::SysVAmd64);
    assert_eq!(CallingConvention::from_name("unknown"), CallingConvention::Stdcall); // Default
}

#[test]
fn test_calling_convention_from_option() {
    assert_eq!(CallingConvention::from_option(Some("cdecl")), CallingConvention::Cdecl);
    assert_eq!(CallingConvention::from_option(None), CallingConvention::Stdcall);
}

#[test]
fn test_calling_convention_register_arg_count() {
    assert_eq!(CallingConvention::Stdcall.register_arg_count(), 0);
    assert_eq!(CallingConvention::Cdecl.register_arg_count(), 0);
    assert_eq!(CallingConvention::Thiscall.register_arg_count(), 1);
    assert_eq!(CallingConvention::Fastcall.register_arg_count(), 2);
    assert_eq!(CallingConvention::MsX64.register_arg_count(), 4);
    assert_eq!(CallingConvention::SysVAmd64.register_arg_count(), 6);
}

#[test]
fn test_calling_convention_callee_cleans_stack() {
    assert!(CallingConvention::Stdcall.callee_cleans_stack());
    assert!(!CallingConvention::Cdecl.callee_cleans_stack());
    assert!(CallingConvention::Thiscall.callee_cleans_stack());
    assert!(CallingConvention::Fastcall.callee_cleans_stack());
    assert!(!CallingConvention::MsX64.callee_cleans_stack());
    assert!(!CallingConvention::SysVAmd64.callee_cleans_stack());
}

// ============================================================================
// Monitor Tests
// ============================================================================

#[test]
fn test_max_insn_monitor() {
    let mut mon = MaxInsnMonitor::new(10);
    assert_eq!(mon.count(), 0);
    mon.reset();
    assert_eq!(mon.count(), 0);
}

#[test]
fn test_max_hit_monitor() {
    let mut mon = MaxHitMonitor::new(5);
    assert_eq!(mon.get_count(0x401000), 0);
    mon.reset();
    assert_eq!(mon.get_count(0x401000), 0);
}

#[test]
fn test_breakpoint_monitor() {
    let mut mon = BreakpointMonitor::new();
    assert!(mon.breakpoints.is_empty());

    mon.add(0x401000);
    mon.add(0x402000);
    assert_eq!(mon.breakpoints.len(), 2);
    assert!(mon.breakpoints.contains(&0x401000));

    mon.remove(0x401000);
    assert_eq!(mon.breakpoints.len(), 1);
    assert!(!mon.breakpoints.contains(&0x401000));
}

#[test]
fn test_mnemonic_monitor() {
    let mon = MnemonicMonitor::new(vec!["call".to_string(), "jmp".to_string()]);
    // Just verify construction works
    drop(mon);
}

// ============================================================================
// Hook Tests
// ============================================================================

#[test]
fn test_recording_hook() {
    let mut hook = RecordingHook::new();
    assert!(hook.get_calls().is_empty());

    let api = FunctionApi::unknown(0x401000);
    let result = hook.handle(&api, &[1, 2, 3]);

    assert_eq!(result, HookResult::NotHandled);
    assert_eq!(hook.get_calls().len(), 1);
    assert_eq!(hook.get_calls()[0].name, "sub_401000");
    assert_eq!(hook.get_calls()[0].args, vec![1, 2, 3]);

    hook.clear();
    assert!(hook.get_calls().is_empty());
}

#[test]
fn test_fn_hook() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let handled = Arc::new(AtomicBool::new(false));
    let handled_clone = handled.clone();

    let mut h = hook(move |_api, _argv| {
        handled_clone.store(true, Ordering::SeqCst);
        HookResult::Handled
    });

    let api = FunctionApi::unknown(0x401000);
    let result = h.handle(&api, &[]);

    assert!(handled.load(Ordering::SeqCst));
    assert_eq!(result, HookResult::Handled);
}

#[test]
fn test_named_hook() {
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::Arc;

    let call_count = Arc::new(AtomicI32::new(0));
    let count_clone = call_count.clone();

    let mut h = named_hook("target_func", move |_api, _argv| {
        count_clone.fetch_add(1, Ordering::SeqCst);
        HookResult::Handled
    });

    // Non-matching name
    let api = FunctionApi::new(
        "int".to_string(),
        "".to_string(),
        None,
        "other_func".to_string(),
        vec![],
    );
    let result = h.handle(&api, &[]);
    assert_eq!(result, HookResult::NotHandled);
    assert_eq!(call_count.load(Ordering::SeqCst), 0);

    // Matching name
    let api = FunctionApi::new(
        "int".to_string(),
        "".to_string(),
        None,
        "target_func".to_string(),
        vec![],
    );
    let result = h.handle(&api, &[]);
    assert_eq!(result, HookResult::Handled);
    assert_eq!(call_count.load(Ordering::SeqCst), 1);
}

// ============================================================================
// Hexdump Tests
// ============================================================================

#[test]
fn test_hexdump_basic() {
    let data = b"Hello, World!";
    let dump = Hexdump::new(data);
    let lines: Vec<String> = dump.lines();

    assert!(!lines.is_empty());
    // First line should contain the hex representation
    assert!(lines[0].contains("48")); // 'H'
    assert!(lines[0].contains("65")); // 'e'
}

#[test]
fn test_hexdump_with_offset() {
    let data = b"Test";
    let dump = Hexdump::new(data).with_offset(0x1000);
    let lines: Vec<String> = dump.lines();

    assert!(!lines.is_empty());
    // Should contain the offset
    assert!(lines[0].contains("1000") || lines[0].contains("00001000"));
}

#[test]
fn test_hexdump_display() {
    let data = b"ABCD";
    let dump = Hexdump::new(data);
    let output = format!("{}", dump);

    assert!(output.contains("41")); // 'A'
    assert!(output.contains("42")); // 'B'
    assert!(output.contains("43")); // 'C'
    assert!(output.contains("44")); // 'D'
}

// ============================================================================
// Workspace Config Tests
// ============================================================================

#[test]
fn test_workspace_config_default() {
    let config = WorkspaceConfig::default();
    assert!(config.analyze);
    assert!(!config.reanalyze);
    assert!(!config.verbose);
    assert!(config.should_save);
    assert!(config.load_resources);
    assert!(config.nx);
}

#[test]
fn test_workspace_config_quick() {
    let config = WorkspaceConfig::quick();
    assert!(config.analyze);
    assert!(!config.should_save);
    assert!(!config.load_resources);
}

#[test]
fn test_workspace_config_reanalyze() {
    let config = WorkspaceConfig::reanalyze();
    assert!(config.analyze);
    assert!(config.reanalyze);
    assert!(config.should_save);
}

#[test]
fn test_shellcode_config_default() {
    let config = ShellcodeConfig::default();
    assert_eq!(config.arch, "i386");
    assert_eq!(config.base, SHELLCODE_BASE);
    assert_eq!(config.entry_point, 0);
    assert!(config.analyze);
    assert!(!config.should_save);
}

#[test]
fn test_shellcode_config_x86() {
    let config = ShellcodeConfig::x86();
    assert_eq!(config.arch, "i386");
}

#[test]
fn test_shellcode_config_x64() {
    let config = ShellcodeConfig::x64();
    assert_eq!(config.arch, "amd64");
}

#[test]
fn test_shellcode_config_builder() {
    let config = ShellcodeConfig::x86()
        .with_base(0x400000)
        .with_entry(0x100);

    assert_eq!(config.base, 0x400000);
    assert_eq!(config.entry_point, 0x100);
}

#[test]
fn test_version_check() {
    assert!(VersionCheck::Match.is_ok());
    assert!(VersionCheck::Match.is_exact_match());

    assert!(VersionCheck::Missing.is_ok());
    assert!(!VersionCheck::Missing.is_exact_match());

    let mismatch = VersionCheck::Mismatch {
        wanted: "1.0".to_string(),
        found: "0.9".to_string(),
    };
    assert!(!mismatch.is_ok());
    assert!(!mismatch.is_exact_match());
}

// ============================================================================
// Error Type Tests
// ============================================================================

#[test]
fn test_error_display() {
    use vivutils::VivUtilsError;

    let err = VivUtilsError::FunctionNotFound { address: 0x401000 };
    let msg = format!("{}", err);
    assert!(msg.contains("401000"));

    let err = VivUtilsError::BasicBlockNotFound { address: 0x402000 };
    let msg = format!("{}", err);
    assert!(msg.contains("402000"));

    let err = VivUtilsError::EmulationStopped { reason: "test".to_string() };
    let msg = format!("{}", err);
    assert!(msg.contains("test"));
}

// ============================================================================
// New Feature Tests (from gap closure)
// ============================================================================

#[test]
fn test_string_encoding_enum() {
    use vivutils::StringEncoding;

    let ascii = StringEncoding::Ascii;
    let unicode = StringEncoding::Unicode;

    assert_ne!(ascii, unicode);
}

#[test]
fn test_string_entry_struct() {
    use vivutils::StringEntry;
    use vivutils::StringEncoding;

    let entry = StringEntry {
        va: 0x401000,
        content: "Hello".to_string(),
        encoding: StringEncoding::Ascii,
    };

    assert_eq!(entry.va, 0x401000);
    assert_eq!(entry.content, "Hello");
    assert_eq!(entry.encoding, StringEncoding::Ascii);
}

#[test]
fn test_workspace_meta_struct() {
    use vivutils::WorkspaceMeta;

    let meta = WorkspaceMeta {
        md5sum: "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        storage_name: Some("test.exe".to_string()),
        vivutils_version: Some("0.1.0".to_string()),
        architecture: Some("i386".to_string()),
        platform: Some("windows".to_string()),
        format: Some("PE".to_string()),
    };

    assert!(meta.md5sum.len() == 32);
    assert_eq!(meta.storage_name, Some("test.exe".to_string()));
}

#[test]
fn test_memory_map_struct() {
    use vivutils::MemoryMap;

    let map = MemoryMap {
        base: 0x400000,
        size: 0x1000,
        perms: 5, // R+X
        name: ".text".to_string(),
    };

    assert_eq!(map.base, 0x400000);
    assert_eq!(map.size, 0x1000);
    assert_eq!(map.name, ".text");
}

#[test]
fn test_compute_md5() {
    use vivutils::compute_md5;

    let data = b"Hello, World!";
    let hash = compute_md5(data);

    // Verify it's a valid MD5 hash format
    assert_eq!(hash.len(), 32);
    assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn test_vivutils_version() {
    use vivutils::VIVUTILS_VERSION;

    // Should match Cargo.toml version
    assert!(!VIVUTILS_VERSION.is_empty());
    // Version format should be semver-like
    assert!(VIVUTILS_VERSION.contains('.'));
}

// ============================================================================
// FLIRT Tests
// ============================================================================

#[test]
fn test_flirt_database_creation() {
    use vivutils::flirt::FlirtDatabase;

    let db = FlirtDatabase::new();
    assert_eq!(db.pattern_count(), 0);
}

#[test]
fn test_flirt_database_default() {
    use vivutils::flirt::FlirtDatabase;

    let db = FlirtDatabase::with_known_apis();
    assert!(db.is_known("GetProcAddress"));
    assert!(db.is_known("malloc"));
}

#[test]
fn test_flirt_pattern_creation() {
    use vivutils::flirt::FlirtPattern;

    let mut pattern = FlirtPattern::new();
    pattern.pattern.push(Some(0x55)); // push ebp
    pattern.pattern.push(Some(0x8B));
    pattern.pattern.push(Some(0xEC));
    pattern.public_names.push((0, "test_func".to_string()));

    assert_eq!(pattern.pattern.len(), 3);
    assert_eq!(pattern.get_primary_name(), Some("test_func"));
}

// ============================================================================
// Emulator Snapshot Tests
// ============================================================================

#[test]
fn test_emulator_snapshot_basic() {
    use vivutils::emulator::EmulatorSnapshot;

    let snap = EmulatorSnapshot::new(0x401000, 0x7FFE0000);
    assert_eq!(snap.pc, 0x401000);
    assert_eq!(snap.sp, 0x7FFE0000);
}

#[test]
fn test_emulator_snapshot_registers() {
    use vivutils::emulator::EmulatorSnapshot;
    use std::collections::HashMap;

    let mut snap = EmulatorSnapshot::new(0x401000, 0x7FFE0000);
    snap.registers.insert("RAX".to_string(), 0x1234);
    snap.registers.insert("RBX".to_string(), 0x5678);

    assert_eq!(snap.registers.len(), 2);
    assert_eq!(snap.registers.get("RAX"), Some(&0x1234));
}

#[test]
fn test_emulator_snapshot_memory_deltas() {
    use vivutils::emulator::EmulatorSnapshot;

    let mut snap = EmulatorSnapshot::new(0x401000, 0x7FFE0000);
    snap.add_memory_delta(0x500000, vec![0x90, 0x90, 0x90]);
    snap.add_memory_delta(0x600000, vec![0xCC]);

    assert_eq!(snap.memory_deltas.len(), 2);
}
