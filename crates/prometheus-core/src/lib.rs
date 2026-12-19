//! Pure types, rules, replay, Merkle, threshold counting, and crypto/storage traits.
//!
//! Wave 0 skeleton: `no_std` + `alloc`. Production types still live in the
//! facade `prometheus_identity` crate. Phase 1 moves them here.
//! This crate does no I/O, uses no randomness, has no clock, and does no JSON parsing.

#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

/// Wave 0 marker so the crate is not empty.
pub const WAVE0_CORE: &str = "prometheus-core";
