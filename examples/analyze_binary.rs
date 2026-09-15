//! Example: Analyze a binary using vivisect-rs and vivutils-rs together.

use std::path::Path;
use vivisect_rs::analysis::CodeFlowAnalyzer;
use vivisect_rs::core::VivWorkspace;
use vivutils::hexdump::Hexdump;
use vivutils::strings::{get_function_constants, read_string};
use vivutils::{Function, InstructionFunctionIndex, CFG};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing so warn/debug output is visible when running this example.
    tracing_subscriber::fmt::init();

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <binary_path>", args[0]);
        std::process::exit(1);
    }

    let binary_path = &args[1];
    println!("=== Rust Vivisect + VivUtils Test ===\n");
    println!("Analyzing: {}\n", binary_path);

    // Load the binary using vivisect-rs
    let mut workspace = VivWorkspace::new();
    workspace.load_from_file(Path::new(binary_path))?;

    // Get entry points before analysis
    let entry_points = workspace.entry_points().to_vec();
    println!("Found {} entry points", entry_points.len());

    // Run code flow analysis from entry points
    println!("Running code flow analysis...");
    let mut analyzer = CodeFlowAnalyzer::new();
    for &ep in &entry_points {
        analyzer.add_entry_point(ep);
    }
    let result = analyzer.analyze(&mut workspace)?;
    println!("  Instructions analyzed: {}", result.instructions_analyzed);
    println!(
        "  Functions discovered: {}",
        result.functions_discovered.len()
    );
    println!("  Blocks discovered: {}", result.blocks_discovered.len());

    // Add discovered functions to the workspace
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

    // Get workspace statistics
    let stats = workspace.stats();
    println!("\n=== Workspace Statistics ===");
    println!("  Architecture: {:?}", workspace.architecture());
    println!("  Segments: {}", stats.segments);
    println!("  Functions: {}", stats.functions);
    println!("  Symbols: {}", stats.symbols);
    println!("  Locations: {}", stats.locations);
    println!("  Xrefs: {}", stats.xrefs);

    // Get entry points
    println!("\n=== Entry Points ===");
    for &ep in &entry_points {
        println!("  {:#x}", ep);
    }

    // List some functions using vivutils::Function
    let functions = workspace.get_functions();
    println!("\n=== Functions (first 10) ===");
    for (i, &func_va) in functions.iter().take(10).enumerate() {
        let func = Function::new(&workspace, func_va);
        let name = func.name().unwrap_or_else(|| format!("sub_{:x}", func_va));
        let blocks = func.basic_blocks();
        println!(
            "  {}. {:#x} {} ({} blocks, {} bytes)",
            i + 1,
            func_va,
            name,
            blocks.len(),
            func.size()
        );
    }

    // Build instruction index if we have functions
    if !functions.is_empty() {
        println!("\n=== Building Instruction Function Index ===");
        let index = InstructionFunctionIndex::new(&workspace);

        // Test lookups on entry points
        for &ep in entry_points.iter().take(3) {
            match index.get(ep) {
                Ok(func_va) => println!("  {:#x} -> function at {:#x}", ep, func_va),
                Err(e) => println!("  {:#x} -> not in function: {}", ep, e),
            }
        }

        // Analyze first function's CFG
        if let Some(&first_func) = functions.first() {
            let func = Function::new(&workspace, first_func);
            println!("\n=== CFG Analysis for {:#x} ===", first_func);

            let cfg = CFG::new(&func);
            println!("  Total blocks: {}", cfg.block_count());

            let roots = cfg.get_root_basic_blocks();
            println!("  Root blocks: {}", roots.len());
            for root in &roots {
                println!("    {:#x} (size: {} bytes)", root.va, root.size);
            }

            let leaves = cfg.get_leaf_basic_blocks();
            println!("  Leaf blocks: {}", leaves.len());
            for leaf in leaves.iter().take(5) {
                println!("    {:#x} (size: {} bytes)", leaf.va, leaf.size);
            }

            // Get constants from this function
            let constants = get_function_constants(&workspace, first_func);
            if !constants.is_empty() {
                println!("\n  Constants found: {}", constants.len());
                for c in constants.iter().take(10) {
                    println!("    {:#x} ({})", c, c);
                }
            }
        }
    }

    // Read some memory and hexdump it
    if let Some(&ep) = entry_points.first() {
        println!("\n=== Hexdump at Entry Point {:#x} ===", ep);
        if let Ok(bytes) = workspace.read_memory(ep, 64) {
            let dump = Hexdump::new(&bytes).with_offset(ep);
            for line in dump.lines().iter().take(5) {
                println!("  {}", line);
            }
        }
    }

    // Try to read some strings from data sections
    println!("\n=== Sample String Reads ===");
    let segments = workspace.get_segments();
    for seg in segments.iter().take(3) {
        if let Some(s) = read_string(&workspace, seg.va, 32) {
            if s.len() > 3 && s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                println!("  {:#x} ({}): \"{}\"", seg.va, seg.name, s);
            }
        }
    }

    println!("\n=== Analysis Complete ===");
    Ok(())
}
