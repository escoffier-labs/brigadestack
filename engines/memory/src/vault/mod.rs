//! Operator-vault projection, read path, and inbox-propose write-back
//! (`src/brigade/obsidian_vault.py` and `src/brigade/memory_vault.py`).

pub mod config;
pub mod fs;
pub mod kernel;
pub mod project;
pub mod propose;
pub mod read;
pub mod redact;
