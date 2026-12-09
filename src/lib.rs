//! guix-rs-demo — a std-only tour of GNU Guix store internals.
//!
//! - [`base32`][]: the Nix base32 alphabet used in store paths
//! - [`hash`][]: SHA-256 (self-contained implementation)
//! - [`store_path`][]: store path types and fingerprint hashing

pub mod base32;
pub mod hash;
pub mod store_path;
