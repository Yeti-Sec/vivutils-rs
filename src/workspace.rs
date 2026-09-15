//! Workspace management utilities.
//!
//! This module provides utilities for workspace creation, loading, and version tracking.

use crate::error::{VivUtilsError, VivUtilsResult};
use crate::types::Address;
use std::path::Path;

/// Default base address for shellcode analysis.
pub const SHELLCODE_BASE: Address = 0x690000;

/// Workspace version metadata key.
const VERSION_KEY: &str = "vivutils_version";

/// Crate version for embedding in workspaces.
pub const VIVUTILS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Configuration for loading/creating a workspace.
#[derive(Debug, Clone)]
pub struct WorkspaceConfig {
    /// Whether to analyze the workspace after loading.
    pub analyze: bool,
    /// Whether to reanalyze even if already analyzed.
    pub reanalyze: bool,
    /// Whether to enable verbose logging.
    pub verbose: bool,
    /// Whether to save the workspace after analysis.
    pub should_save: bool,
    /// Load resources from PE files.
    pub load_resources: bool,
    /// Enable NX (non-executable) memory semantics.
    pub nx: bool,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            analyze: true,
            reanalyze: false,
            verbose: false,
            should_save: true,
            load_resources: true,
            nx: true,
        }
    }
}

impl WorkspaceConfig {
    /// Create a new workspace config with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a config for quick analysis (no saving).
    pub fn quick() -> Self {
        Self {
            analyze: true,
            reanalyze: false,
            verbose: false,
            should_save: false,
            load_resources: false,
            nx: true,
        }
    }

    /// Create a config for reanalysis.
    pub fn reanalyze() -> Self {
        Self {
            analyze: true,
            reanalyze: true,
            verbose: false,
            should_save: true,
            load_resources: true,
            nx: true,
        }
    }
}

/// Configuration for shellcode analysis.
#[derive(Debug, Clone)]
pub struct ShellcodeConfig {
    /// Architecture (e.g., "i386", "amd64").
    pub arch: String,
    /// Base address for loading shellcode.
    pub base: Address,
    /// Entry point offset relative to base.
    pub entry_point: Address,
    /// Whether to analyze after loading.
    pub analyze: bool,
    /// Whether to save the workspace.
    pub should_save: bool,
    /// Path to save the workspace (if should_save is true).
    pub save_path: Option<String>,
}

impl Default for ShellcodeConfig {
    fn default() -> Self {
        Self {
            arch: "i386".to_string(),
            base: SHELLCODE_BASE,
            entry_point: 0,
            analyze: true,
            should_save: false,
            save_path: None,
        }
    }
}

impl ShellcodeConfig {
    /// Create config for 32-bit x86 shellcode.
    pub fn x86() -> Self {
        Self {
            arch: "i386".to_string(),
            ..Default::default()
        }
    }

    /// Create config for 64-bit x86 shellcode.
    pub fn x64() -> Self {
        Self {
            arch: "amd64".to_string(),
            ..Default::default()
        }
    }

    /// Set the base address.
    pub fn with_base(mut self, base: Address) -> Self {
        self.base = base;
        self
    }

    /// Set the entry point offset.
    pub fn with_entry(mut self, entry: Address) -> Self {
        self.entry_point = entry;
        self
    }

    /// Enable saving.
    pub fn with_save(mut self, path: &str) -> Self {
        self.should_save = true;
        self.save_path = Some(path.to_string());
        self
    }
}

/// Workspace metadata for version tracking.
#[derive(Debug, Clone)]
pub struct WorkspaceMeta {
    /// MD5 hash of the primary file.
    pub md5sum: String,
    /// Original file path.
    pub storage_name: Option<String>,
    /// Version of vivutils that created/modified this workspace.
    pub vivutils_version: Option<String>,
    /// Architecture.
    pub architecture: Option<String>,
    /// Platform.
    pub platform: Option<String>,
    /// File format.
    pub format: Option<String>,
}

/// Get the first set of metadata from a workspace.
///
/// This is for the first loaded file. If other files have been added,
/// this may not return what you expect.
#[must_use]
pub fn get_workspace_first_meta<W: WorkspaceExt>(vw: &W) -> Option<WorkspaceMeta> {
    vw.get_first_meta()
}

/// Get the MD5 hash of the sample in the workspace.
#[must_use]
pub fn get_workspace_sample_md5<W: WorkspaceExt>(vw: &W) -> Option<String> {
    vw.get_first_meta().map(|m| m.md5sum)
}

/// Set the vivutils version in workspace metadata.
pub fn set_workspace_version<W: WorkspaceMutExt>(vw: &mut W) {
    vw.set_meta(VERSION_KEY, VIVUTILS_VERSION);
}

/// Get the vivutils version from workspace metadata.
#[must_use]
pub fn get_workspace_version<W: WorkspaceExt>(vw: &W) -> Option<String> {
    vw.get_meta(VERSION_KEY)
}

/// Check if workspace version matches current vivutils version.
pub fn check_workspace_version<W: WorkspaceExt>(vw: &W) -> VersionCheck {
    let wanted = VIVUTILS_VERSION;
    let found = get_workspace_version(vw);

    match found {
        Some(v) if v == wanted => VersionCheck::Match,
        Some(v) => VersionCheck::Mismatch {
            wanted: wanted.to_string(),
            found: v,
        },
        None => VersionCheck::Missing,
    }
}

/// Result of a version check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionCheck {
    /// Versions match.
    Match,
    /// Version mismatch.
    Mismatch {
        /// Expected version.
        wanted: String,
        /// Found version.
        found: String,
    },
    /// No version information in workspace.
    Missing,
}

impl VersionCheck {
    /// Returns true if versions match or no version was set.
    pub fn is_ok(&self) -> bool {
        matches!(self, VersionCheck::Match | VersionCheck::Missing)
    }

    /// Returns true only if versions match exactly.
    pub fn is_exact_match(&self) -> bool {
        matches!(self, VersionCheck::Match)
    }
}

/// Extension trait for workspace read operations.
pub trait WorkspaceExt {
    /// Get the first file's metadata.
    fn get_first_meta(&self) -> Option<WorkspaceMeta>;

    /// Get a metadata value by key.
    fn get_meta(&self, key: &str) -> Option<String>;
}

/// Extension trait for workspace write operations.
pub trait WorkspaceMutExt: WorkspaceExt {
    /// Set a metadata value.
    fn set_meta(&mut self, key: &str, value: &str);
}

// Implement WorkspaceExt for VivWorkspace
impl WorkspaceExt for vivisect_rs::core::VivWorkspace {
    fn get_first_meta(&self) -> Option<WorkspaceMeta> {
        self.get_files().first().map(|file| WorkspaceMeta {
            md5sum: file.md5.clone().unwrap_or_else(|| {
                // Compute MD5 if not available
                "unknown".to_string()
            }),
            storage_name: Some(file.name.clone()),
            vivutils_version: self.get_meta(VERSION_KEY).map(|s| s.to_string()),
            architecture: Some(format!("{:?}", self.architecture())),
            platform: Some(format!("{:?}", file.format)),
            format: Some(format!("{:?}", file.format)),
        })
    }

    fn get_meta(&self, key: &str) -> Option<String> {
        vivisect_rs::core::VivWorkspace::get_meta(self, key).map(|s| s.to_string())
    }
}

// Implement WorkspaceMutExt for VivWorkspace
impl WorkspaceMutExt for vivisect_rs::core::VivWorkspace {
    fn set_meta(&mut self, key: &str, value: &str) {
        vivisect_rs::core::VivWorkspace::set_meta(self, key, value);
    }
}

/// Memory map information.
#[derive(Debug, Clone)]
pub struct MemoryMap {
    /// Base address.
    pub base: Address,
    /// Size in bytes.
    pub size: usize,
    /// Permissions (R=1, W=2, X=4).
    pub perms: u8,
    /// Name/filename.
    pub name: String,
}

/// Maximum file size for loading signature/workspace files (64 MiB).
pub const MAX_SIGNATURE_FILE_SIZE: u64 = 64 * 1024 * 1024;

/// Maximum file size for loading workspace data files (512 MiB).
pub const MAX_WORKSPACE_FILE_SIZE: u64 = 512 * 1024 * 1024;

/// Read a file with a pre-flight size check to prevent OOM on crafted inputs.
pub fn read_file_limited(path: &Path, max_size: u64) -> VivUtilsResult<Vec<u8>> {
    let metadata = std::fs::metadata(path).map_err(VivUtilsError::Io)?;
    let file_size = metadata.len();
    if file_size > max_size {
        return Err(VivUtilsError::Other {
            message: format!(
                "File too large: {} bytes (limit: {} bytes). Path: {}",
                file_size,
                max_size,
                path.display()
            ),
        });
    }
    std::fs::read(path).map_err(VivUtilsError::Io)
}

/// Serialization utilities for workspaces.
pub mod serialization {
    use super::*;
    use std::fs;

    /// Save workspace data to bytes.
    ///
    /// Note: This creates a temporary file on disk.
    #[must_use]
    pub fn save_to_bytes(data: &[u8], path: &Path) -> VivUtilsResult<()> {
        fs::write(path, data).map_err(VivUtilsError::Io)
    }

    /// Load workspace data from bytes with size validation.
    #[must_use]
    pub fn load_from_bytes(path: &Path) -> VivUtilsResult<Vec<u8>> {
        super::read_file_limited(path, super::MAX_WORKSPACE_FILE_SIZE)
    }

    /// Check if a path is a .viv file.
    pub fn is_viv_file(path: &Path) -> bool {
        path.extension()
            .map(|ext| ext.eq_ignore_ascii_case("viv"))
            .unwrap_or(false)
    }

    /// Get the .viv file path for a binary.
    pub fn get_viv_path(binary_path: &Path) -> std::path::PathBuf {
        let mut viv_path = binary_path.to_path_buf();
        let file_name = viv_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        viv_path.set_file_name(format!("{}.viv", file_name));
        viv_path
    }

    /// Check if a cached .viv file exists for a binary.
    pub fn has_cached_viv(binary_path: &Path) -> bool {
        get_viv_path(binary_path).exists()
    }
}

/// Compute MD5 hash of bytes.
pub fn compute_md5(data: &[u8]) -> String {
    let digest = md5::compute(data);
    format!("{:x}", digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_workspace_config_default() {
        let config = WorkspaceConfig::default();
        assert!(config.analyze);
        assert!(!config.reanalyze);
        assert!(config.should_save);
    }

    #[test]
    fn test_shellcode_config_x86() {
        let config = ShellcodeConfig::x86();
        assert_eq!(config.arch, "i386");
        assert_eq!(config.base, SHELLCODE_BASE);
    }

    #[test]
    fn test_shellcode_config_x64() {
        let config = ShellcodeConfig::x64();
        assert_eq!(config.arch, "amd64");
    }

    #[test]
    fn test_version_check() {
        assert!(VersionCheck::Match.is_ok());
        assert!(VersionCheck::Match.is_exact_match());
        assert!(VersionCheck::Missing.is_ok());
        assert!(!VersionCheck::Missing.is_exact_match());
    }

    #[test]
    fn test_is_viv_file() {
        use std::path::Path;
        assert!(serialization::is_viv_file(Path::new("test.viv")));
        assert!(serialization::is_viv_file(Path::new("test.VIV")));
        assert!(!serialization::is_viv_file(Path::new("test.exe")));
    }

    #[test]
    fn test_get_viv_path() {
        use std::path::Path;
        let viv_path = serialization::get_viv_path(Path::new("test.exe"));
        assert!(viv_path.to_string_lossy().ends_with("test.exe.viv"));
    }
}
