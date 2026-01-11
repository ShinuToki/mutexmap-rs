//! Error types for the collector module

use thiserror::Error;

/// Errors that can occur during kernel object enumeration
#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("Failed to open directory '{path}': NTSTATUS 0x{status:08X}")]
    OpenDirectory { path: String, status: u32 },

    #[error("Failed to query directory '{path}': NTSTATUS 0x{status:08X}")]
    QueryDirectory { path: String, status: u32 },
}
