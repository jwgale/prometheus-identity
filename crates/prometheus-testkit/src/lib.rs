//! Golden vectors, the see-walk artifact corpus, and shared fixtures.
//!
//! Wave 0 holds committed v1 golden vectors under `vectors/` and a v1 data
//! directory fixture under `fixtures/`. Tests in the facade crate compare
//! current bytes against those files.

pub use prometheus_core::WAVE0_CORE;

/// Directory of committed v1 golden vector files, relative to this crate.
pub const VECTORS_DIR: &str = "vectors";

/// Directory of the committed v1 data-directory fixture, relative to this crate.
pub const V1_DATA_FIXTURE_DIR: &str = "fixtures/v1-data";
