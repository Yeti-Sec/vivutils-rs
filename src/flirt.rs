//! FLIRT signature support for library function identification.
//!
//! FLIRT (Fast Library Identification and Recognition Technology) is used
//! to identify library functions in binaries based on signature matching.
//!
//! This module provides:
//! - Signature file loading (.sig, .pat, .pat.gz formats)
//! - Function matching against loaded signatures
//! - Workspace integration for marking library functions

use crate::error::{VivUtilsError, VivUtilsResult};
use crate::types::Address;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use vivisect_rs::core::VivWorkspace;

/// Metadata key for marking a function as a library function.
pub const LIBRARY_META_KEY: &str = "is-library";

/// Check if the function at the given address is a library function.
///
/// This may be determined by a signature matching backend.
/// If there's no function at the given address, `false` is returned.
pub fn is_library_function(workspace: &VivWorkspace, va: Address) -> bool {
    workspace
        .get_function(va)
        .and_then(|meta| meta.meta.get(LIBRARY_META_KEY))
        .map(|v| v == "true")
        .unwrap_or(false)
}

/// Mark the function at the given address as a library function.
///
/// If there's no function at the given address, this routine has no effect.
/// Note: The function should also have a name set by the caller.
pub fn make_library_function(workspace: &mut VivWorkspace, va: Address) {
    if let Some(meta) = workspace.get_function_mut(va) {
        meta.meta
            .insert(LIBRARY_META_KEY.to_string(), "true".to_string());
    }
}

/// Mark a function as a library function with a given name.
///
/// The name overrides any existing function name.
pub fn add_function_flirt_match(workspace: &mut VivWorkspace, va: Address, name: &str) {
    make_library_function(workspace, va);
    workspace.set_function_name(va, name);
}

/// A FLIRT signature match.
#[derive(Debug, Clone)]
pub struct FlirtMatch {
    /// The address of the matched function.
    pub address: Address,
    /// The matched function name.
    pub name: String,
    /// Confidence level (0.0 to 1.0).
    pub confidence: f64,
}

/// A FLIRT pattern entry parsed from a .pat file.
#[derive(Debug, Clone)]
pub struct FlirtPattern {
    /// The pattern bytes (with wildcards as None).
    pub pattern: Vec<Option<u8>>,
    /// CRC16 of additional bytes (optional).
    pub crc16: Option<u16>,
    /// CRC length.
    pub crc_len: usize,
    /// Total length.
    pub total_len: usize,
    /// Public names in this module.
    pub public_names: Vec<(usize, String)>,
    /// Referenced names (for validation).
    pub ref_names: Vec<(usize, String)>,
}

impl FlirtPattern {
    /// Create a new pattern.
    pub fn new() -> Self {
        Self {
            pattern: Vec::new(),
            crc16: None,
            crc_len: 0,
            total_len: 0,
            public_names: Vec::new(),
            ref_names: Vec::new(),
        }
    }

    /// Get the primary name (first public name at offset 0, or first public name).
    #[must_use]
    pub fn get_primary_name(&self) -> Option<&str> {
        // Prefer name at offset 0
        for (offset, name) in &self.public_names {
            if *offset == 0 {
                return Some(name.as_str());
            }
        }
        // Otherwise first public name
        self.public_names.first().map(|(_, name)| name.as_str())
    }

    /// Match this pattern against memory at the given address.
    pub fn matches(&self, workspace: &VivWorkspace, va: Address) -> bool {
        if self.pattern.is_empty() {
            return false;
        }

        // Read bytes from workspace
        let bytes = match workspace.read_memory(va, self.pattern.len()) {
            Ok(b) => b,
            Err(_) => return false,
        };

        // Compare with pattern (wildcards always match)
        for (i, pat_byte) in self.pattern.iter().enumerate() {
            if let Some(expected) = pat_byte {
                if i >= bytes.len() || bytes[i] != *expected {
                    return false;
                }
            }
        }

        true
    }
}

impl Default for FlirtPattern {
    fn default() -> Self {
        Self::new()
    }
}

/// FLIRT signature database.
///
/// Loads and matches against FLIRT signature files (.sig, .pat, .pat.gz formats).
/// Uses a prefix index for fast O(1) candidate lookup instead of O(n) linear scan.
pub struct FlirtDatabase {
    /// Known library function names.
    known_functions: HashSet<String>,
    /// Loaded patterns.
    patterns: Vec<FlirtPattern>,
    /// Match cache (address -> matched name).
    match_cache: HashMap<Address, Option<String>>,
    /// Prefix index: maps first two fixed bytes (as u16) to pattern indices.
    /// Built lazily on first match_all() call.
    prefix_index: Option<HashMap<u16, Vec<usize>>>,
    /// Patterns whose first two bytes contain wildcards (always checked).
    wildcard_patterns: Option<Vec<usize>>,
}

impl FlirtDatabase {
    /// Create a new empty database.
    pub fn new() -> Self {
        Self {
            known_functions: HashSet::new(),
            patterns: Vec::new(),
            match_cache: HashMap::new(),
            prefix_index: None,
            wildcard_patterns: None,
        }
    }

    /// Add a known function name.
    pub fn add_known_function(&mut self, name: &str) {
        self.known_functions.insert(name.to_string());
    }

    /// Check if a function name is known.
    pub fn is_known(&self, name: &str) -> bool {
        self.known_functions.contains(name)
    }

    /// Get all known function names.
    pub fn known_functions(&self) -> &HashSet<String> {
        &self.known_functions
    }

    /// Add a pattern to the database.
    pub fn add_pattern(&mut self, pattern: FlirtPattern) {
        if let Some(name) = pattern.get_primary_name() {
            self.known_functions.insert(name.to_string());
        }
        self.patterns.push(pattern);
    }

    /// Get the number of loaded patterns.
    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    /// Clear the match cache.
    pub fn clear_cache(&mut self) {
        self.match_cache.clear();
    }

    /// Build prefix index for fast pattern lookup.
    ///
    /// Groups patterns by the first two fixed (non-wildcard) bytes.
    /// Patterns with wildcards in the first two positions go into the
    /// wildcard bucket and are always checked.
    fn build_prefix_index(&mut self) {
        let mut index: HashMap<u16, Vec<usize>> = HashMap::new();
        let mut wildcards: Vec<usize> = Vec::new();

        for (i, pattern) in self.patterns.iter().enumerate() {
            // Extract first two fixed bytes from pattern
            let mut fixed_bytes = Vec::new();
            for b in &pattern.pattern {
                if fixed_bytes.len() >= 2 {
                    break;
                }
                match b {
                    Some(byte) => fixed_bytes.push(*byte),
                    None => {
                        // Wildcard in first two bytes — put in wildcard bucket
                        break;
                    }
                }
            }

            if fixed_bytes.len() >= 2 {
                let key = ((fixed_bytes[0] as u16) << 8) | (fixed_bytes[1] as u16);
                index.entry(key).or_default().push(i);
            } else {
                wildcards.push(i);
            }
        }

        tracing::debug!(
            "FLIRT prefix index: {} prefix buckets, {} wildcard patterns (of {} total)",
            index.len(),
            wildcards.len(),
            self.patterns.len()
        );

        self.prefix_index = Some(index);
        self.wildcard_patterns = Some(wildcards);
    }

    /// Match a function's bytes against a pattern (no memory reads).
    fn pattern_matches_bytes(pattern: &FlirtPattern, bytes: &[u8]) -> bool {
        if pattern.pattern.is_empty() || bytes.len() < pattern.pattern.len() {
            return false;
        }
        for (i, pat_byte) in pattern.pattern.iter().enumerate() {
            if let Some(expected) = pat_byte {
                if bytes[i] != *expected {
                    return false;
                }
            }
        }
        true
    }

    /// Match a function against all patterns.
    ///
    /// Returns the matched name if found, None otherwise.
    /// Results are cached for performance.
    #[must_use]
    pub fn match_function(&mut self, workspace: &VivWorkspace, va: Address) -> Option<String> {
        // Check cache first
        if let Some(cached) = self.match_cache.get(&va) {
            return cached.clone();
        }

        // Try each pattern
        for pattern in &self.patterns {
            if pattern.matches(workspace, va) {
                if let Some(name) = pattern.get_primary_name() {
                    let name = name.to_string();
                    self.match_cache.insert(va, Some(name.clone()));
                    return Some(name);
                }
            }
        }

        // No match
        self.match_cache.insert(va, None);
        None
    }

    /// Validate that a pattern's reference names match actual xref targets.
    ///
    /// Ports Python's reference validation from flirt.py:170-239.
    /// For each `(offset, name)` in `ref_names`, checks that the instruction
    /// at `func_va + offset` has a code xref to a function with that name.
    fn validate_references(
        pattern: &FlirtPattern,
        workspace: &VivWorkspace,
        func_va: Address,
        resolved: &HashMap<Address, Option<String>>,
    ) -> bool {
        use vivisect_rs::constants::RefType;

        for (ref_offset, ref_name) in &pattern.ref_names {
            let ref_va = func_va + *ref_offset as u64;

            // Find containing instruction location
            let loc_va = match workspace.get_location(ref_va) {
                Some(loc) => loc.va,
                None => return false,
            };

            let mut found = false;
            for (target, ref_type) in workspace.get_xrefs_from(loc_va) {
                if ref_name == "." {
                    // Special wildcard: any data reference
                    if matches!(ref_type, RefType::Data) {
                        found = true;
                        break;
                    }
                } else {
                    if !matches!(ref_type, RefType::Code) {
                        continue;
                    }

                    // Check if the target is a known library function with the right name
                    if let Some(Some(target_name)) = resolved.get(&target) {
                        if target_name == ref_name {
                            found = true;
                            break;
                        }
                    }

                    // Also check workspace function names directly
                    if let Some(meta) = workspace.get_function(target) {
                        if let Some(fname) = &meta.name {
                            if fname == ref_name {
                                found = true;
                                break;
                            }
                        }
                    }
                }
            }

            if !found {
                return false;
            }
        }

        true
    }

    /// Match all functions in a workspace using prefix-indexed lookup.
    ///
    /// Builds a prefix index on first call, then uses it to narrow candidates.
    /// Validates reference names (ref_names) against workspace xrefs to reduce
    /// false positives, matching Python flirt.py's reference validation.
    pub fn match_all(&mut self, workspace: &VivWorkspace) -> Vec<FlirtMatch> {
        if self.prefix_index.is_none() {
            self.build_prefix_index();
        }

        let mut matches = Vec::new();
        let functions = workspace.get_functions();

        let max_pat_len = self
            .patterns
            .iter()
            .map(|p| p.pattern.len())
            .max()
            .unwrap_or(32)
            .min(256);

        // Two-pass approach: first match patterns without references,
        // then match patterns with references (which may depend on first-pass results).
        let mut resolved: HashMap<Address, Option<String>> = HashMap::new();

        let prefix_index = self
            .prefix_index
            .as_ref()
            .expect("build_prefix_index() always sets prefix_index to Some")
            .clone();
        let wildcard_patterns = self
            .wildcard_patterns
            .as_ref()
            .expect("build_prefix_index() always sets wildcard_patterns to Some")
            .clone();

        // Pass 1: match patterns without reference requirements
        for &func_va in &functions {
            if resolved.contains_key(&func_va) {
                continue;
            }

            if is_library_function(workspace, func_va) {
                if let Some(meta) = workspace.get_function(func_va) {
                    resolved.insert(func_va, meta.name.clone());
                }
                continue;
            }

            let bytes = match workspace.read_memory(func_va, max_pat_len) {
                Ok(b) => b,
                Err(_) => continue,
            };

            if bytes.len() < 2 {
                continue;
            }

            let mut candidates: Vec<usize> = Vec::new();

            let key = ((bytes[0] as u16) << 8) | (bytes[1] as u16);
            if let Some(idxs) = prefix_index.get(&key) {
                for &pat_idx in idxs {
                    if Self::pattern_matches_bytes(&self.patterns[pat_idx], &bytes) {
                        candidates.push(pat_idx);
                    }
                }
            }
            for &pat_idx in &wildcard_patterns {
                if Self::pattern_matches_bytes(&self.patterns[pat_idx], &bytes) {
                    candidates.push(pat_idx);
                }
            }

            // Filter to patterns with no references (pass 1)
            let mut names: Vec<String> = Vec::new();
            for &pat_idx in &candidates {
                let pat = &self.patterns[pat_idx];
                if pat.ref_names.is_empty() {
                    if let Some(name) = pat.get_primary_name() {
                        names.push(name.to_string());
                    }
                }
            }

            let unique_names: HashSet<&str> = names.iter().map(|s| s.as_str()).collect();
            if unique_names.len() == 1 {
                let name = names[0].clone();
                resolved.insert(func_va, Some(name.clone()));
                matches.push(FlirtMatch {
                    address: func_va,
                    name,
                    confidence: 1.0,
                });
            } else if unique_names.len() > 1 {
                tracing::debug!(
                    "FLIRT: conflicting names at {:#x}: {:?}",
                    func_va,
                    unique_names
                );
                resolved.insert(func_va, None);
            }
        }

        // Pass 2: match patterns WITH reference requirements
        for &func_va in &functions {
            if resolved.contains_key(&func_va) {
                continue;
            }

            let bytes = match workspace.read_memory(func_va, max_pat_len) {
                Ok(b) => b,
                Err(_) => continue,
            };

            if bytes.len() < 2 {
                continue;
            }

            let mut candidates: Vec<usize> = Vec::new();

            let key = ((bytes[0] as u16) << 8) | (bytes[1] as u16);
            if let Some(idxs) = prefix_index.get(&key) {
                for &pat_idx in idxs {
                    if Self::pattern_matches_bytes(&self.patterns[pat_idx], &bytes) {
                        candidates.push(pat_idx);
                    }
                }
            }
            for &pat_idx in &wildcard_patterns {
                if Self::pattern_matches_bytes(&self.patterns[pat_idx], &bytes) {
                    candidates.push(pat_idx);
                }
            }

            let mut names: Vec<String> = Vec::new();
            for &pat_idx in &candidates {
                let pat = &self.patterns[pat_idx];
                if !pat.ref_names.is_empty()
                    && Self::validate_references(pat, workspace, func_va, &resolved)
                {
                    if let Some(name) = pat.get_primary_name() {
                        names.push(name.to_string());
                    }
                }
            }

            let unique_names: HashSet<&str> = names.iter().map(|s| s.as_str()).collect();
            if unique_names.len() == 1 {
                let name = names[0].clone();
                resolved.insert(func_va, Some(name.clone()));
                matches.push(FlirtMatch {
                    address: func_va,
                    name,
                    confidence: 0.9, // slightly lower confidence for ref-validated matches
                });
            } else if unique_names.len() > 1 {
                tracing::debug!(
                    "FLIRT: conflicting ref-validated names at {:#x}: {:?}",
                    func_va,
                    unique_names
                );
                resolved.insert(func_va, None);
            }
        }

        matches
    }
}

impl Default for FlirtDatabase {
    fn default() -> Self {
        Self::new()
    }
}

impl FlirtDatabase {
    /// Create a database pre-seeded with common Windows API and C runtime function names.
    pub fn with_known_apis() -> Self {
        let mut db = Self::new();
        let common_apis = [
            "GetProcAddress",
            "LoadLibraryA",
            "LoadLibraryW",
            "VirtualAlloc",
            "VirtualFree",
            "VirtualProtect",
            "CreateFileA",
            "CreateFileW",
            "ReadFile",
            "WriteFile",
            "CloseHandle",
            "GetModuleHandleA",
            "GetModuleHandleW",
            "HeapAlloc",
            "HeapFree",
            "malloc",
            "free",
            "memcpy",
            "memset",
            "strlen",
            "strcpy",
            "strcmp",
        ];
        for api in common_apis {
            db.add_known_function(api);
        }
        db
    }
}

/// Apply FLIRT matches to a workspace.
///
/// For each matched function, marks it as a library function
/// and sets its name.
pub fn apply_flirt_matches(workspace: &mut VivWorkspace, matches: &[FlirtMatch]) {
    for m in matches {
        add_function_flirt_match(workspace, m.address, &m.name);
    }
}

/// Get all library functions in a workspace.
pub fn get_library_functions(workspace: &VivWorkspace) -> Vec<Address> {
    workspace
        .get_functions()
        .into_iter()
        .filter(|&va| is_library_function(workspace, va))
        .collect()
}

/// Load a FLIRT signature file.
///
/// Supports .pat (text pattern) and .pat.gz (gzip compressed) formats.
/// Note: Binary .sig format requires external library support.
#[must_use]
pub fn load_flirt_signature<P: AsRef<Path>>(path: P) -> VivUtilsResult<FlirtDatabase> {
    let path = path.as_ref();
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

    match ext.to_lowercase().as_str() {
        "pat" => load_pat_file(path),
        "gz" => {
            // Check if it's a .pat.gz file
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            if stem.ends_with(".pat") {
                load_pat_gz_file(path)
            } else {
                Err(VivUtilsError::Other {
                    message: format!("Unsupported signature format: {}", path.display()),
                })
            }
        }
        "sig" => {
            // Binary .sig format - parsed via lancelot-flirt
            load_sig_file(path)
        }
        _ => Err(VivUtilsError::Other {
            message: format!("Unknown signature file extension: {}", ext),
        }),
    }
}

/// Load a .pat file (text format).
fn load_pat_file<P: AsRef<Path>>(path: P) -> VivUtilsResult<FlirtDatabase> {
    let buf = crate::workspace::read_file_limited(
        path.as_ref(),
        crate::workspace::MAX_SIGNATURE_FILE_SIZE,
    )?;
    load_pat_from_reader(BufReader::new(buf.as_slice()))
}

/// Load a .pat.gz file (gzip compressed).
fn load_pat_gz_file<P: AsRef<Path>>(path: P) -> VivUtilsResult<FlirtDatabase> {
    let buf = crate::workspace::read_file_limited(
        path.as_ref(),
        crate::workspace::MAX_SIGNATURE_FILE_SIZE,
    )?;

    let mut decoder = flate2::read::GzDecoder::new(buf.as_slice());
    let mut content = String::new();
    decoder
        .read_to_string(&mut content)
        .map_err(|e| VivUtilsError::Other {
            message: format!("Failed to decompress .pat.gz: {}", e),
        })?;

    load_pat_from_reader(BufReader::new(content.as_bytes()))
}

/// Load a .sig file (IDA FLAIR binary format) using lancelot-flirt.
fn load_sig_file<P: AsRef<Path>>(path: P) -> VivUtilsResult<FlirtDatabase> {
    let buf = crate::workspace::read_file_limited(
        path.as_ref(),
        crate::workspace::MAX_SIGNATURE_FILE_SIZE,
    )?;

    let sigs = lancelot_flirt::sig::parse(&buf).map_err(|e| VivUtilsError::Other {
        message: format!("Failed to parse .sig file: {}", e),
    })?;

    let mut db = FlirtDatabase::new();
    for sig in &sigs {
        // Convert lancelot FlirtSignature to our FlirtPattern
        let mut pattern = FlirtPattern::new();

        // Convert byte signature
        for elem in &sig.byte_sig.0 {
            match elem {
                lancelot_flirt::SigElement::Byte(b) => pattern.pattern.push(Some(*b)),
                lancelot_flirt::SigElement::Wildcard => pattern.pattern.push(None),
            }
        }

        // Convert names
        for name in &sig.names {
            match name {
                lancelot_flirt::Symbol::Public(n) => {
                    let clean_name = n.name.strip_prefix('_').unwrap_or(&n.name).to_string();
                    pattern.public_names.push((n.offset as usize, clean_name));
                }
                lancelot_flirt::Symbol::Local(n) => {
                    let clean_name = n.name.strip_prefix('_').unwrap_or(&n.name).to_string();
                    pattern.public_names.push((n.offset as usize, clean_name));
                }
                lancelot_flirt::Symbol::Reference(n) => {
                    let clean_name = n.name.strip_prefix('_').unwrap_or(&n.name).to_string();
                    pattern.ref_names.push((n.offset as usize, clean_name));
                }
            }
        }

        pattern.crc_len = sig.size_of_bytes_crc16 as usize;
        pattern.crc16 = Some(sig.crc16);
        pattern.total_len = sig.size_of_function as usize;

        if !pattern.public_names.is_empty() {
            db.add_pattern(pattern);
        }
    }

    tracing::info!(
        "Loaded {} FLIRT signatures from .sig file: {}",
        db.pattern_count(),
        path.as_ref().display()
    );
    Ok(db)
}

/// Parse .pat content from a reader.
fn load_pat_from_reader<R: BufRead>(reader: R) -> VivUtilsResult<FlirtDatabase> {
    let mut db = FlirtDatabase::new();

    for line in reader.lines() {
        let line = line.map_err(VivUtilsError::Io)?;
        let line = line.trim();

        // Skip empty lines and comments
        if line.is_empty() || line.starts_with(';') || line == "---" {
            continue;
        }

        // Parse pattern line
        if let Some(pattern) = parse_pat_line(line) {
            db.add_pattern(pattern);
        }
    }

    Ok(db)
}

/// Parse a single .pat line.
///
/// Format: PATTERN CRC_LEN TOTAL_LEN CRC16 :PUBLIC_NAMES ^REF_NAMES
/// Example: 558BEC83EC..5DC3 00 0000 00000000 :0000 _func ^0010 _ref
fn parse_pat_line(line: &str) -> Option<FlirtPattern> {
    let mut pattern = FlirtPattern::new();

    // Split by whitespace
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }

    // First part is the hex pattern
    let hex_pattern = parts[0];
    for i in (0..hex_pattern.len()).step_by(2) {
        if i + 1 < hex_pattern.len() {
            let byte_str = &hex_pattern[i..i + 2];
            if byte_str == ".." {
                pattern.pattern.push(None); // Wildcard
            } else if let Ok(b) = u8::from_str_radix(byte_str, 16) {
                pattern.pattern.push(Some(b));
            }
        }
    }

    // Parse remaining fields
    let mut i = 1;
    while i < parts.len() {
        let part = parts[i];

        // Public name (starts with :)
        if part.starts_with(':') {
            // Format: :OFFSET NAME or :OFFSET
            if let Some(offset_str) = part.strip_prefix(':') {
                if let Ok(offset) = usize::from_str_radix(offset_str, 16) {
                    // Next part should be the name
                    if i + 1 < parts.len()
                        && !parts[i + 1].starts_with(':')
                        && !parts[i + 1].starts_with('^')
                    {
                        let name = parts[i + 1].to_string();
                        // Remove leading underscore if present (common in FLIRT)
                        let name = name.strip_prefix('_').unwrap_or(&name).to_string();
                        pattern.public_names.push((offset, name));
                        i += 1;
                    }
                }
            }
        }
        // Reference name (starts with ^)
        else if part.starts_with('^') {
            if let Some(offset_str) = part.strip_prefix('^') {
                if let Ok(offset) = usize::from_str_radix(offset_str, 16) {
                    // Next part should be the name
                    if i + 1 < parts.len()
                        && !parts[i + 1].starts_with(':')
                        && !parts[i + 1].starts_with('^')
                    {
                        let name = parts[i + 1].to_string();
                        let name = name.strip_prefix('_').unwrap_or(&name).to_string();
                        pattern.ref_names.push((offset, name));
                        i += 1;
                    }
                }
            }
        }
        // CRC length (2 hex digits)
        else if part.len() == 2 {
            if let Ok(crc_len) = usize::from_str_radix(part, 16) {
                pattern.crc_len = crc_len;
            }
        }
        // Total length (4 hex digits)
        else if part.len() == 4 {
            if let Ok(total_len) = usize::from_str_radix(part, 16) {
                pattern.total_len = total_len;
            }
        }
        // CRC16 (8 hex digits)
        else if part.len() == 8 {
            if let Ok(crc) = u32::from_str_radix(part, 16) {
                pattern.crc16 = Some(crc as u16);
            }
        }

        i += 1;
    }

    // Only return patterns with at least one public name
    if pattern.public_names.is_empty() {
        return None;
    }

    Some(pattern)
}

/// Load multiple signature files into a single database.
#[must_use]
pub fn load_flirt_signatures<P: AsRef<Path>>(paths: &[P]) -> VivUtilsResult<FlirtDatabase> {
    let mut db = FlirtDatabase::new();

    for path in paths {
        match load_flirt_signature(path) {
            Ok(loaded) => {
                for pattern in loaded.patterns {
                    db.add_pattern(pattern);
                }
            }
            Err(e) => {
                tracing::warn!("Failed to load signature file: {}", e);
            }
        }
    }

    Ok(db)
}

/// Match functions against FLIRT signatures and apply matches to workspace.
///
/// Returns the number of functions matched.
pub fn match_function_flirt_signatures(
    workspace: &mut VivWorkspace,
    signatures: &mut FlirtDatabase,
) -> usize {
    let matches = signatures.match_all(workspace);
    let count = matches.len();

    for m in matches {
        add_function_flirt_match(workspace, m.address, &m.name);
    }

    count
}

/// Register FLIRT signature analyzers with the workspace.
///
/// This creates analyzers that will apply FLIRT signatures during analysis.
#[must_use]
pub fn register_flirt_signature_analyzers<P: AsRef<Path>>(
    workspace: &mut VivWorkspace,
    sig_paths: &[P],
) -> VivUtilsResult<()> {
    let mut db = load_flirt_signatures(sig_paths)?;

    // Apply matches to all existing functions
    let matched = match_function_flirt_signatures(workspace, &mut db);
    tracing::info!("FLIRT matched {} functions", matched);

    Ok(())
}

/// Get the best name from a FLIRT match.
///
/// Prefers shorter names without special characters.
#[must_use]
pub fn get_match_name(pattern: &FlirtPattern) -> Option<String> {
    let mut best_name: Option<&str> = None;
    let mut best_score = 0;

    for (offset, name) in &pattern.public_names {
        let mut score = 100;

        // Prefer offset 0
        if *offset == 0 {
            score += 50;
        }

        // Prefer shorter names
        score -= name.len();

        // Penalize names with special chars
        if name.contains('@') || name.contains('?') || name.contains('$') {
            score -= 30;
        }

        if score > best_score || best_name.is_none() {
            best_score = score;
            best_name = Some(name.as_str());
        }
    }

    best_name.map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flirt_database() {
        let db = FlirtDatabase::with_known_apis();
        assert!(db.is_known("GetProcAddress"));
        assert!(db.is_known("malloc"));
        assert!(!db.is_known("unknown_func"));
    }

    #[test]
    fn test_flirt_match() {
        let m = FlirtMatch {
            address: 0x401000,
            name: "test_func".to_string(),
            confidence: 0.95,
        };
        assert_eq!(m.address, 0x401000);
        assert_eq!(m.name, "test_func");
    }

    #[test]
    fn test_flirt_pattern_new() {
        let pattern = FlirtPattern::new();
        assert!(pattern.pattern.is_empty());
        assert!(pattern.public_names.is_empty());
        assert!(pattern.ref_names.is_empty());
    }

    #[test]
    fn test_parse_pat_line() {
        // Test a simple pattern line
        let line = "558BEC83EC..5DC3 00 0000 00000000 :0000 _test_func";
        let pattern = parse_pat_line(line).expect("Should parse");

        assert!(!pattern.pattern.is_empty());
        assert_eq!(pattern.public_names.len(), 1);
        assert_eq!(pattern.public_names[0].0, 0); // offset
        assert_eq!(pattern.public_names[0].1, "test_func"); // name without underscore
    }

    #[test]
    fn test_parse_pat_line_with_wildcards() {
        let line = "55..EC :0000 _func";
        let pattern = parse_pat_line(line).expect("Should parse");

        assert_eq!(pattern.pattern.len(), 3);
        assert_eq!(pattern.pattern[0], Some(0x55)); // 55
        assert_eq!(pattern.pattern[1], None); // .. (wildcard)
        assert_eq!(pattern.pattern[2], Some(0xEC)); // EC
    }

    #[test]
    fn test_get_match_name() {
        let mut pattern = FlirtPattern::new();
        pattern.public_names.push((0, "simple".to_string()));
        pattern
            .public_names
            .push((10, "?decorated@name".to_string()));

        let name = get_match_name(&pattern);
        assert_eq!(name, Some("simple".to_string()));
    }

    #[test]
    fn test_flirt_database_add_pattern() {
        let mut db = FlirtDatabase::new();
        let mut pattern = FlirtPattern::new();
        pattern.public_names.push((0, "my_func".to_string()));

        db.add_pattern(pattern);

        assert!(db.is_known("my_func"));
        assert_eq!(db.pattern_count(), 1);
    }
}
