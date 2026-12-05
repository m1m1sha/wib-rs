//! Public Rust API and native host interface.

pub use wib_core::{core, directed};
#[cfg(windows)]
pub use wib_windows as win32;
#[cfg(windows)]
pub mod ffi;
