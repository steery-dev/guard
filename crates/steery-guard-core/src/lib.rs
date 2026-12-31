//! Clean, zero-cycle Public Guard core (`PolyForm-Shield-1.0.0`).
//!
//! Shares canonical `steery.trust.v1` trust-chain and `steery:zk:v2` `TrustEnvelope` wire types
//! via `steery-trust-core` with zero closed-crate dependencies so macOS, Linux, and iOS execute
//! one single cryptographic and trust verification engine.

mod action_body;
pub mod chain;
pub mod confinement;
pub mod crypto;
pub mod egress;
pub mod ffi;
pub mod secrets;
pub mod update;
