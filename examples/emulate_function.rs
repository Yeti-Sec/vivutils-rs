//! Example: Emulate a function using icicle-emu backend.
//!
//! This example demonstrates:
//! - Loading a binary with vivisect-rs
//! - Creating an emulator from the workspace
//! - Setting up registers and memory
//! - Emulating code

use std::path::Path;
use vivisect_rs::analysis::CodeFlowAnalyzer;
use vivisect_rs::core::VivWorkspace;

#[cfg(feature = "icicle")]
use vivisect_rs::emulator::CpuEmulator;
#[cfg(feature = "icicle")]
use vivutils::emulator::WorkspaceEmulator;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing so warn/debug output is visible when running this example.
    tracing_subscriber::fmt::init();

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <binary_path> [function_va]", args[0]);
        std::process::exit(1);
    }

    let binary_path = &args[1];
    let func_va: Option<u64> = args.get(2).and_then(|s| {
        if s.starts_with("0x") || s.starts_with("0X") {
            u64::from_str_radix(&s[2..], 16).ok()
        } else {
            s.parse().ok()
        }
    });

    println!("=== Icicle Emulator Integration Test ===\n");
    println!("Binary: {}", binary_path);

    // Load the binary
    let mut workspace = VivWorkspace::new();
    workspace.load_from_file(Path::new(binary_path))?;

    // Run code flow analysis
    let entry_points = workspace.entry_points().to_vec();
    let mut analyzer = CodeFlowAnalyzer::new();
    for &ep in &entry_points {
        analyzer.add_entry_point(ep);
    }
    let result = analyzer.analyze(&mut workspace)?;
    println!(
        "Analysis: {} functions, {} blocks discovered",
        result.functions_discovered.len(),
        result.blocks_discovered.len()
    );

    // Add discovered functions
    for func_va in analyzer.get_functions() {
        let meta = vivisect_rs::core::workspace::FunctionMeta {
            name: None,
            calling_convention: None,
            ret_type: None,
            args: Vec::new(),
            locals: Vec::new(),
            meta: std::collections::HashMap::new(),
        };
        let _ = workspace.add_function(func_va, meta);
    }

    #[cfg(feature = "icicle")]
    {
        println!("\n=== Creating Workspace Emulator ===");

        // Create emulator from workspace
        let mut emu = match WorkspaceEmulator::from_workspace(&workspace) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("Failed to create emulator: {}", e);
                eprintln!(
                    "Make sure GHIDRA_SRC environment variable is set to Ghidra source directory"
                );
                return Ok(());
            }
        };

        println!("Emulator created successfully");
        println!("Architecture: {}", workspace.architecture().name());

        // Get target function
        let target_func = func_va.unwrap_or_else(|| entry_points.first().copied().unwrap_or(0));

        if target_func == 0 {
            println!("No target function specified");
            return Ok(());
        }

        println!("\n=== Emulating Function at {:#x} ===", target_func);

        // Set up for emulation
        emu.set_max_insn(1000); // Limit instructions
        emu.set_max_hit(10); // Limit loops

        // Set PC to function start
        emu.set_pc(target_func)?;

        // Step through a few instructions using the inner emulator directly
        println!("\nStepping through first 20 instructions:");
        for i in 0..20 {
            let pc = emu.get_pc();

            // Get disassembly if available
            let disasm = emu
                .inner()
                .get_disasm(pc)
                .unwrap_or_else(|| "???".to_string());

            // Use the inner emulator's run method for better control
            let result = emu.inner_mut().run(1);

            match result {
                Ok((_steps, reason)) => {
                    let new_pc = emu.get_pc();
                    println!(
                        "  {:2}. {:#012x}: {:30} -> {:#x}",
                        i + 1,
                        pc,
                        disasm,
                        new_pc
                    );

                    // Check for terminal conditions
                    match reason {
                        vivisect_rs::emulator::StopReason::StepLimit(_) => continue,
                        vivisect_rs::emulator::StopReason::ReachedTarget => continue,
                        other => {
                            println!("      Stopped: {:?}", other);
                            break;
                        }
                    }
                }
                Err(e) => {
                    println!("  Error at {:#x}: {}", pc, e);
                    break;
                }
            }
        }

        // Show final state
        println!("\n=== Final State ===");
        println!("PC: {:#x}", emu.get_pc());
        println!("SP: {:#x}", emu.get_sp());
        println!("Instructions executed: {}", emu.instruction_count());

        // Try to read some registers
        if let Ok(val) = emu.read_register("RAX") {
            println!("RAX: {:#x}", val);
        } else if let Ok(val) = emu.read_register("EAX") {
            println!("EAX: {:#x}", val);
        }
    }

    #[cfg(not(feature = "icicle"))]
    {
        println!("\nIcicle emulator not enabled. Run with --features icicle");
    }

    println!("\n=== Done ===");
    Ok(())
}
