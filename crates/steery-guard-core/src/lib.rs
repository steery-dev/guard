//! Clean, zero-cycle Public Guard core (`PolyForm-Shield-1.0.0`).
//!
//! Zero dependency on `steery-types`: designed to compile cleanly as a standalone public
//! repository (`github.com/steery-dev/steery-guard`) and bind into Swift via UniFFI so macOS,
//! Linux, and iOS share one single cryptographic and trust verification engine.

pub mod chain;
pub mod confinement;
pub mod crypto;
pub mod secrets;
pub mod update;
