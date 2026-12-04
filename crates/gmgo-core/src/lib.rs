//! gmgo-core: the pieces of gmgo that do not need a network or a GUI: the
//! sealed vault and its master key, the audit log, the socket protocol, and
//! the rules for what agents may add or do. Each module says what it holds.

pub mod annotate;
pub mod approvals;
pub mod audit;
pub mod backup;
pub mod bindings;
pub mod crypto;
pub mod dotenv;
pub mod error;
pub mod keystore;
pub mod model;
pub mod paths;
pub mod presets;
pub mod projects;
pub mod proto;
pub mod rules;
pub mod settings;
pub mod text;
pub mod time;
pub mod vault;

pub use error::{Error, Result};

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
