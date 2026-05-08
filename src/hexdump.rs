//! Hexdump utility for memory visualization.

/// Hexdump formatter for byte data.
///
/// Produces output similar to the `xxd` or `hexdump` utilities.
pub struct Hexdump<'a> {
    /// The data to display.
    data: &'a [u8],
    /// Base offset for address display.
    offset: u64,
    /// Bytes per line (default: 16).
    bytes_per_line: usize,
    /// Whether to collapse duplicate lines with "*".
    collapse_duplicates: bool,
}

impl<'a> Hexdump<'a> {
    /// Create a new hexdump formatter.
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            offset: 0,
            bytes_per_line: 16,
            collapse_duplicates: true,
        }
    }

    /// Set the base offset for address display.
    pub fn with_offset(mut self, offset: u64) -> Self {
        self.offset = offset;
        self
    }

    /// Set bytes per line.
    pub fn with_bytes_per_line(mut self, count: usize) -> Self {
        self.bytes_per_line = count;
        self
    }

    /// Disable collapsing of duplicate lines.
    pub fn no_collapse(mut self) -> Self {
        self.collapse_duplicates = false;
        self
    }

    /// Format a single line of hexdump output.
    fn format_line(&self, offset: u64, bytes: &[u8]) -> String {
        let mut hex_part = String::new();
        let mut ascii_part = String::new();

        // First 8 bytes
        for (i, &b) in bytes.iter().take(8).enumerate() {
            if i > 0 {
                hex_part.push(' ');
            }
            hex_part.push_str(&format!("{:02x}", b));
        }

        // Padding if less than 8 bytes
        for _ in bytes.len()..8 {
            hex_part.push_str("   ");
        }

        hex_part.push_str("  ");

        // Second 8 bytes
        for (i, &b) in bytes.iter().skip(8).take(8).enumerate() {
            if i > 0 {
                hex_part.push(' ');
            }
            hex_part.push_str(&format!("{:02x}", b));
        }

        // Padding if less than 16 bytes
        for _ in bytes.len().saturating_sub(8)..8 {
            hex_part.push_str("   ");
        }

        // ASCII representation
        for &b in bytes {
            if (0x20..0x7F).contains(&b) {
                ascii_part.push(b as char);
            } else {
                ascii_part.push('.');
            }
        }

        // Pad ASCII if needed
        for _ in bytes.len()..self.bytes_per_line {
            ascii_part.push(' ');
        }

        format!("{:08x}  {}  |{}|", offset, hex_part, ascii_part)
    }

    /// Generate hexdump lines.
    pub fn lines(&self) -> Vec<String> {
        let mut result = Vec::new();
        let mut last_bytes: Option<Vec<u8>> = None;
        let mut last_was_star = false;

        for (i, chunk) in self.data.chunks(self.bytes_per_line).enumerate() {
            let line_offset = self.offset + (i * self.bytes_per_line) as u64;
            let current_bytes = chunk.to_vec();

            if self.collapse_duplicates {
                if Some(&current_bytes) == last_bytes.as_ref() {
                    if !last_was_star {
                        result.push("*".to_string());
                        last_was_star = true;
                    }
                    continue;
                }
            }

            result.push(self.format_line(line_offset, chunk));
            last_bytes = Some(current_bytes);
            last_was_star = false;
        }

        // Final address line
        result.push(format!("{:08x}", self.offset + self.data.len() as u64));

        result
    }
}

impl<'a> std::fmt::Display for Hexdump<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for line in self.lines() {
            writeln!(f, "{}", line)?;
        }
        Ok(())
    }
}

impl<'a> IntoIterator for &Hexdump<'a> {
    type Item = String;
    type IntoIter = std::vec::IntoIter<String>;

    fn into_iter(self) -> Self::IntoIter {
        self.lines().into_iter()
    }
}

/// Create a hexdump string from bytes.
pub fn hexdump(data: &[u8], offset: u64) -> String {
    Hexdump::new(data).with_offset(offset).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hexdump_basic() {
        let data = b"Hello, World!";
        let dump = Hexdump::new(data);
        let lines = dump.lines();

        assert!(!lines.is_empty());
        assert!(lines[0].contains("48 65 6c 6c 6f"));
    }

    #[test]
    fn test_hexdump_with_offset() {
        let data = b"Test";
        let dump = Hexdump::new(data).with_offset(0x1000);
        let lines = dump.lines();

        assert!(lines[0].starts_with("00001000"));
    }

    #[test]
    fn test_hexdump_duplicate_collapse() {
        let data = [0u8; 48]; // 3 identical lines
        let dump = Hexdump::new(&data);
        let lines = dump.lines();

        // Should have first line, *, and final address
        assert!(lines.iter().any(|l| l == "*"));
    }

    #[test]
    fn test_hexdump_no_collapse() {
        let data = [0u8; 48];
        let dump = Hexdump::new(&data).no_collapse();
        let lines = dump.lines();

        // Should not have any "*" lines
        assert!(!lines.iter().any(|l| l == "*"));
    }

    #[test]
    fn test_hexdump_function() {
        let data = b"Quick test";
        let output = hexdump(data, 0x400);
        assert!(output.contains("00000400"));
    }
}
