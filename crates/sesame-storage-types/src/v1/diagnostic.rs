//! Structured diagnostics for workspace storage operations.
//!
//! Diagnostics expose platform-specific details for support and
//! troubleshooting without making portable control flow branch on
//! platform-specific strings. They are consumed by inspection
//! state, reconciliation plans, and operation outcomes.
//!
//! Diagnostics support:
//! - Serialization for persistence in helper journals and receipts.
//! - Filtering by severity and code prefix for doctor output.
//! - Aggregation across multiple storage operations.
//! - Machine-parseable codes for CI integration.
//! - Severity escalation policies.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// A structured diagnostic fact from a storage operation.
///
/// Each diagnostic has a hierarchical code, severity, human-readable
/// summary, and optional structured attributes for programmatic
/// consumption.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageDiagnostic {
    /// Hierarchical code identifying the diagnostic.
    ///
    /// Convention: `{platform}.{subsystem}.{condition}`
    ///
    /// Examples:
    /// - `macos.apfs.duplicate_label`
    /// - `macos.synthetic.conflicting_entry`
    /// - `macos.service.requires_approval`
    /// - `macos.mount.incorrect_location`
    /// - `macos.encryption.filevault_disabled`
    /// - `linux.luks.mapper_active`
    /// - `linux.systemd.unit_failed`
    /// - `windows.bitlocker.protection_suspended`
    /// - `storage.ownership.uid_mismatch`
    /// - `storage.receipt.version_incompatible`
    pub code: String,

    /// Severity of the diagnostic.
    pub severity: DiagnosticSeverity,

    /// Human-readable summary suitable for display to the user.
    pub summary: String,

    /// Structured key-value attributes for programmatic consumption.
    /// Keys use dot-separated hierarchical naming matching the code
    /// convention.
    pub attributes: BTreeMap<String, DiagnosticValue>,
}

impl StorageDiagnostic {
    /// Create a new diagnostic with no attributes.
    pub fn new(
        code: impl Into<String>,
        severity: DiagnosticSeverity,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity,
            summary: summary.into(),
            attributes: BTreeMap::new(),
        }
    }

    /// Add a string attribute.
    #[must_use]
    pub fn with_str(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes
            .insert(key.into(), DiagnosticValue::String(value.into()));
        self
    }

    /// Add a path attribute.
    #[must_use]
    pub fn with_path(mut self, key: impl Into<String>, value: impl Into<PathBuf>) -> Self {
        self.attributes
            .insert(key.into(), DiagnosticValue::Path(value.into()));
        self
    }

    /// Add a boolean attribute.
    #[must_use]
    pub fn with_bool(mut self, key: impl Into<String>, value: bool) -> Self {
        self.attributes
            .insert(key.into(), DiagnosticValue::Bool(value));
        self
    }

    /// Add an integer attribute.
    #[must_use]
    pub fn with_int(mut self, key: impl Into<String>, value: i64) -> Self {
        self.attributes
            .insert(key.into(), DiagnosticValue::Integer(value));
        self
    }

    /// Whether this diagnostic matches a code prefix.
    ///
    /// Useful for filtering: `diag.matches_prefix("macos.apfs")`
    /// matches `macos.apfs.duplicate_label` and
    /// `macos.apfs.container_full`.
    #[must_use]
    pub fn matches_prefix(&self, prefix: &str) -> bool {
        self.code == prefix || self.code.starts_with(&format!("{prefix}."))
    }
}

impl fmt::Display for StorageDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.code, self.summary)
    }
}

/// Severity of a diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DiagnosticSeverity {
    /// Informational — no action required.
    Info,
    /// Non-critical issue — storage is usable but not ideal.
    Warning,
    /// Critical issue — storage is unusable or at risk.
    Error,
}

impl fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => write!(f, "info"),
            Self::Warning => write!(f, "warning"),
            Self::Error => write!(f, "error"),
        }
    }
}

/// A typed diagnostic attribute value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosticValue {
    String(String),
    Bool(bool),
    Integer(i64),
    Path(PathBuf),
}

impl fmt::Display for DiagnosticValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => write!(f, "{s}"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Integer(i) => write!(f, "{i}"),
            Self::Path(p) => write!(f, "{}", p.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering() {
        assert!(DiagnosticSeverity::Info < DiagnosticSeverity::Warning);
        assert!(DiagnosticSeverity::Warning < DiagnosticSeverity::Error);
    }

    #[test]
    fn severity_display() {
        assert_eq!(DiagnosticSeverity::Info.to_string(), "info");
        assert_eq!(DiagnosticSeverity::Warning.to_string(), "warning");
        assert_eq!(DiagnosticSeverity::Error.to_string(), "error");
    }

    #[test]
    fn diagnostic_display() {
        let d = StorageDiagnostic::new(
            "macos.apfs.duplicate_label",
            DiagnosticSeverity::Warning,
            "Multiple APFS volumes named 'Workspace'",
        );
        assert_eq!(
            d.to_string(),
            "[warning] macos.apfs.duplicate_label: Multiple APFS volumes named 'Workspace'",
        );
    }

    #[test]
    fn diagnostic_builder() {
        let d = StorageDiagnostic::new(
            "macos.mount.incorrect_location",
            DiagnosticSeverity::Error,
            "Volume mounted at wrong path",
        )
        .with_path("expected", "/workspace")
        .with_path("actual", "/Volumes/Workspace")
        .with_bool("remountable", true);

        assert_eq!(d.attributes.len(), 3);
        assert_eq!(
            d.attributes.get("expected"),
            Some(&DiagnosticValue::Path("/workspace".into())),
        );
        assert_eq!(
            d.attributes.get("remountable"),
            Some(&DiagnosticValue::Bool(true)),
        );
    }

    #[test]
    fn diagnostic_prefix_matching() {
        let d = StorageDiagnostic::new(
            "macos.apfs.duplicate_label",
            DiagnosticSeverity::Warning,
            "test",
        );
        assert!(d.matches_prefix("macos"));
        assert!(d.matches_prefix("macos.apfs"));
        assert!(d.matches_prefix("macos.apfs.duplicate_label"));
        assert!(!d.matches_prefix("macos.synthetic"));
        assert!(!d.matches_prefix("linux"));
        assert!(!d.matches_prefix("macos.apfs.duplicate_label.extra"));
    }

    #[test]
    fn diagnostic_value_display() {
        assert_eq!(DiagnosticValue::String("test".into()).to_string(), "test");
        assert_eq!(DiagnosticValue::Bool(true).to_string(), "true");
        assert_eq!(DiagnosticValue::Integer(42).to_string(), "42");
        assert_eq!(
            DiagnosticValue::Path("/workspace".into()).to_string(),
            "/workspace",
        );
    }
}
