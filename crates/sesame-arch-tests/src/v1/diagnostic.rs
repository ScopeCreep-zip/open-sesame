use std::path::PathBuf;

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Diagnostic {
    pub path: PathBuf,
    pub line: usize,
    pub rule: String,
    pub detail: String,
}

impl Diagnostic {
    pub fn new(
        path: impl Into<PathBuf>,
        line: usize,
        rule: &str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            line,
            rule: rule.into(),
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{} [{}] {}",
            self.path.display(),
            self.line,
            self.rule,
            self.detail
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum InspectionError {
    #[error("cannot inspect {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot parse {path}: {detail}")]
    Parse { path: PathBuf, detail: String },
    #[error("incomplete inspection: {0}")]
    Coverage(String),
    #[error("Cargo metadata failed: {0}")]
    Metadata(String),
}

/// Read UTF-8 source while retaining its diagnostic path.
/// # Errors
/// Returns an I/O error for inaccessible files or invalid UTF-8 contents.
pub fn read(path: &std::path::Path) -> Result<String, InspectionError> {
    std::fs::read_to_string(path).map_err(|source| InspectionError::Io {
        path: path.into(),
        source,
    })
}
