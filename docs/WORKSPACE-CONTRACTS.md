# Prometheus workspace contracts

Cargo workspace segmentation, frozen interface contracts, and the multi-agent execution roadmap.

- **Status:** proposal for Jason Gale's review, companion to [`ARCHITECTURE-PLAN.md`](ARCHITECTURE-PLAN.md). Section references such as "plan 6.5" point there.
- **Code baseline:** `main` at `2c7d7ff` (PR #3, Phase 0a). One facade package `prometheus_identity`. All 604 tests pass with `cargo +1.85.0 test`. Prior documentation baseline was `3a9c2a4` / 593 tests.
- **Purpose:** let several coding agents extract and build crates in parallel without merge conflicts and without changing behavior, with the 604 tests (and Wave 0 additions) as the non-regression harness. The live floor is `tests/BASELINE_TEST_COUNT`.

---

## 1. Rules of engagement

1. **Phase 1 moves code. It does not change behavior.**
   - Every public item that exists at `2c7d7ff` keeps its path under `prometheus_identity::` (the facade, section 4.11) until Phase 1 ends.
   - Error variants and error text stay identical, because the tests assert on substrings.
   - Signed bytes, hashed bytes, and file layouts stay identical.
2. **Each workstream owns paths exclusively.** A workstream edits only the crate directory and the `src/` shim files assigned to it in section 8. Shared files (root `Cargo.toml`, `src/lib.rs`, `.github/`, `Cargo.lock`) belong to Phase 0 and to contract-change PRs.
3. **Contracts freeze at the end of Phase 0.** The trait and type sketches in section 4 are the contract. Changing one needs a contract-change PR (section 9) that merges before any dependent work rebases.
4. **The test count never goes down.**
   - A PR may move a test, but it keeps the test's name.
   - CI compares the count of passing tests with a baseline file (section 7).
5. **No new external dependency outside `[workspace.dependencies]`.** Phase 0 declares today's pins. Phase 2 contract-change PRs add the new ones listed in plan 7.8.

---

## 2. Constraints from the current tree

Every constraint below is something the split must not break.

| Constraint | Fact | Consequence |
|---|---|---|
| Toolchain | `rust-toolchain.toml` pins `1.85.0`. `Cargo.toml` has `rust-version = "1.85"`. `Cargo.lock` holds `clap 4.6.6`, whose manifest needs edition 2024 support, so rustc 1.83 cannot even parse it. | CI tests both `1.85.0` and `stable`. |
| Edition | 2021 | Stay on 2021. Changing editions is not part of this work. |
| Binary name and path | `scripts/*.sh` run `cargo build` and then `target/debug/prometheus` (30 call sites) or `target/release/prometheus` (11 call sites). `BROWSER-WALK.md` uses `cargo run --release -- …`. | The root package keeps a `[[bin]] name = "prometheus"`. `default-members` must cover it. |
| Library paths | `src/main.rs` imports `prometheus_identity::…`. Tests import `crate::…`. | The facade keeps every module name: `act_bundle`, `error`, `holder_sign`, `host`, `interface`, `issuer_crypto`, `kernel`, `kill_bundle`, `log_chain`, `log_proof`, `log_tree_head`, `operator_page`, `presentation`, `records`, `runtime_check`, `seal_bundle`, `store`, `svid`, `threshold`, `tokens`, `wimse`. It also keeps the root re-exports in `src/lib.rs`. |
| Hash-sensitive serde | `log_chain.rs` `line_hash_content` hashes `serde_json::to_string(&LogEvent)`. Field order and `skip_serializing_if` attributes are therefore the hash format. `records.rs` keeps `threshold_n = 1` and empty cascade lists out of the JSON "so old logs still hash". | `LogEvent` moves byte for byte, guarded by golden vectors. |
| Hashed document bytes | `kernel.rs` `present_x509_svid` and `present_wimse` hash `serde_json::to_string_pretty(&presentation)` plus `"\n"` into the SVID URI, the WIT `sub`, and `Content-Digest`. | That pretty form is frozen in `prometheus-wire`. |
| Signed concatenations | `records.rs` `*_issuer_signature_message`, `presentation.rs` `presentation_message`, `tokens.rs` `decision_receipt_message`, `holder_challenge_message`, `verifier_challenge_message`, `log_tree_head.rs` `signed_tree_head_message`, and `issuance_log_line_issuer_signature_message`. | These are v1, frozen with golden vectors. |
| On-disk layout | `store.rs`: `issuer.json`, `issuer.secret`, `biscuit.secret`, `issuance.log`, `issuer-member-<16 hex>.secret`, plus `agent_types/`, `instances/`, `capabilities/`, `chains/`, `holders/`. | Frozen as the v1 layout. Standing store data-a must open unchanged. |
| Source-text tests | 18 tests read source files with `include_str!`: `runtime_check.rs` (9 read itself, 4 read `main.rs`), `holder_sign.rs` (reads itself, `runtime_check.rs`, `main.rs`), and `host.rs` (reads `src/host.rs` and `see-walk/cold-restore-two-host/ANSWERS.md` via `CARGO_MANIFEST_DIR`). | Self-reads survive a move. Cross-file reads must be rewritten (section 7.3). |
| Injected clock | `set_now_for_test` is called 90 times in `kernel.rs` tests, 29 in `host.rs`, 9 in `svid.rs`, and once in `wimse.rs`. | The method stays on `Kernel`. Core functions take `now` as a parameter. |
| Test-only helpers shared across modules | `svid.rs` `emit_illegal_laboratory_x509_svid` and `wimse.rs` `emit_illegal_laboratory_wit` are `#[cfg(test)] pub(crate)` and called from `kernel.rs` tests. `Kernel::verifier_challenge_count` is `#[cfg(test)] pub(crate)`. | They become `pub` behind a `test-vectors` feature that only dev-dependencies enable (section 7.4). |
| Tests that need the whole kernel | All 19 `svid.rs` tests and 11 of 12 `wimse.rs` tests build a `Kernel`. Many `runtime_check.rs` tests start a host. | Those tests cannot live in leaf crates. They stay in facade shims until Phase 1 wave 3, then move up (section 7.2). |
| Cross-module calls that set crate order | `host.rs` `apply_runtime_check_request` calls `runtime_check::LaboratoryRuntime` and `holder_sign::sign_holder_proof`. In the other direction, `runtime_check.rs` imports `host::LABORATORY_PUBLIC_CHECK_NAME`. `host.rs` and `runtime_check.rs` each define their own private `LABORATORY_WELL_KNOWN_CHECK_PATH`. | `prometheus-net` depends on `prometheus-sdk`, never the reverse. Phase 0 moves the protocol constants (public check name, loopback bind, well-known path) into `prometheus-wire::names` so that cycle disappears. |
| What the runtime's production code imports | `runtime_check.rs` production code uses only `error`, `host::LABORATORY_PUBLIC_CHECK_NAME`, `kernel::CheckDecision`, and `presentation::parse_presentation_json`. `holder_sign.rs` uses only `error` and `tokens`. | After Phase 0, `prometheus-sdk` needs no kernel, store, or net dependency. The kernel appears only in its dev-dependencies. |
| Obsolete patch script | `scripts/apply_verify_threshold.py` rewrites `src/records.rs`, `src/store.rs`, `src/kernel.rs`, and `src/main.rs` under a hardcoded `/home/jason/Projects/Prometheus`. | Phase 0 moves it to `scripts/historical/`. It is not run by any test. |

---

## 3. Crate layout

```text
prometheus-identity/                 (workspace root; package prometheus_identity = facade + `prometheus` bin)
├── Cargo.toml                       (workspace manifest + facade package)
├── rust-toolchain.toml              (1.85.0)
├── src/                             (facade shims: one file per historical module)
└── crates/
    ├── prometheus-core/             pure types, rules, replay, Merkle, threshold counting, crypto and storage traits
    ├── prometheus-crypto/           ML-DSA, Ed25519, SHA-256 now; aws-lc-rs, SLH-DSA, HMAC, BLAKE3, HKDF later
    ├── prometheus-wire/             byte-exact v1 JSON formats, bundle files, HTTP bodies; v2 envelopes
    ├── prometheus-capability/       Biscuit envelope (v1); MAC leases and caveats (v2)
    ├── prometheus-wraps/            X.509-SVID and WIMSE wraps; RFC 9421 signature bases
    ├── prometheus-store/            filesystem persistence, secret files, writer lock, backup and restore
    ├── prometheus-verifier/         Store B logic: present, wrap, and kill verification; later sessions, leases, feed
    ├── prometheus-kernel/           the issuing Kernel (single writer): the five system calls and market commands
    ├── prometheus-sdk/              agent runtime client, holder signing, and later VaultGuard for proxy vaults
    ├── prometheus-net/              HTTP host routes, TLS, the well-known document, later the feed; operator UI assets
    ├── prometheus-cli/              the clap command tree (today's main.rs)
    └── prometheus-testkit/          shared fixtures, golden vectors, artifact corpus, adversarial harness (dev only)
```

Each crate exists because of a concrete code fact or attack surface:

| Crate | Why it is separate | `std` | External dependencies (Phase 1) |
|---|---|---|---|
| `prometheus-core` | Proof target (plan 9). It must be free of I/O, clocks, randomness, and JSON parsing so Kani and Verus can reason about it. | Target `no_std` + `alloc` (section 4.2) | `serde`, `serde_json` (alloc, for `Capability.caveats`), `chrono` (alloc and serde), `zeroize` |
| `prometheus-crypto` | Algorithm agility. Backends change (plan 7.8) without touching logic. | `std` | `fips204`, `ed25519-dalek`, `sha2`, `hex` |
| `prometheus-wire` | v1 bytes are the hash and signature input. They must not drift when logic is refactored. Proxy vaults need the formats without the kernel. | `std` | `serde`, `serde_json`, `hex` |
| `prometheus-capability` | `biscuit-auth` is the heaviest dependency, and only the issuing Check path needs it. Vaults verify MAC leases instead. | `std` | `biscuit-auth` |
| `prometheus-wraps` | The X.509 and JOSE stack, which upgrades on its own schedule (RFC 9881, RFC 9964) | `std` | `rcgen`, `x509-parser`, `base64`, `time` |
| `prometheus-store` | Persistence stays swappable. Single-writer locking (plan B6, B7). | `std` | none beyond the workspace crates |
| `prometheus-verifier` | Today a verifier is a full `Kernel` that owns an `issuer.secret`. Public check hosts and proxy vaults must verify without any issuing material. | `std` | none beyond the workspace crates |
| `prometheus-kernel` | The stateful issuing service, keeping today's `Kernel` API | `std` | `ulid` (identifiers), `chrono` (clock) |
| `prometheus-sdk` | What agents and SanctumAI link against (plan 6.6) | `std` | `rustls`, `webpki-roots` (public check client) |
| `prometheus-net` | Servers, TLS, and routes. The only crate that binds sockets. | `std` | none new in Phase 1 |
| `prometheus-cli` | Operator surface. Scripts depend on it. | `std` | `clap`, `anyhow` |
| `prometheus-testkit` | Golden vectors, the `see-walk` artifact corpus, multi-process fixtures, and the adversarial harness need one home above the kernel | `std` | `tempfile` |

Where the three cryptographic tiers from plan 7.4 live, so each tier can change without touching the others:

| Tier | Crates and features (Phase 2) | Versions (from the brief) |
|---|---|---|
| 0. Rare control plane, hash-only | `prometheus-crypto` feature `slh-dsa`; `prometheus-wire::v2::TrustBundleManifest`; an offline signing command in `prometheus-cli`; manifest pinning in `prometheus-verifier` | `fips205` 0.5.0 or `slh-dsa` 0.2.0 (`SLH-DSA-SHA2-192s` or `128s`) |
| 1. Session setup and trust-domain boundary | `prometheus-crypto` feature `aws-lc` (ML-DSA-65 and 87); `prometheus-wraps` `svid_v2` and `wimse_v2`; `prometheus-net::tls` (X25519MLKEM768, mutual TLS, exporter); checkpoint signing in `prometheus-kernel` | `aws-lc-rs` 1.20.0, `rustls` 0.23.49 or later, `rcgen` 0.14.12 |
| 2. Hot path, symmetric | `prometheus-crypto` feature `mac`; `prometheus-capability::mac_lease`; sessions and leases in `prometheus-verifier`; `Session` in `prometheus-sdk`; `biscuit-auth` 7.0.0 in `prometheus-capability` where a public-key chain is still needed | `hmac` 0.13.0, `hkdf` 0.13.0, `blake3` 1.8.9, `zeroize` 1.9.2, `biscuit-auth` 7.0.0 |

If a lattice assumption weakens, only the Tier 1 row changes: its keys are tagged and listed in a Tier 0 manifest.

---

## 4. Frozen contracts

The sketches give names, ownership, and signatures. Comments state constraints. Bodies are omitted.

- Every item marked "moved" keeps today's name, signature, and behavior, including `chrono::DateTime<Utc>` timestamps.
- Every other item is *proposed*. Proposed items take `Timestamp` (section 4.2), which converts losslessly to and from `DateTime<Utc>`.

### 4.1 Workspace manifest

```toml
# Cargo.toml (root). Phase 0 writes this once. Workstreams do not edit it.
[workspace]
resolver = "2"
members = [
    "crates/prometheus-core", "crates/prometheus-crypto", "crates/prometheus-wire",
    "crates/prometheus-capability", "crates/prometheus-wraps", "crates/prometheus-store",
    "crates/prometheus-verifier", "crates/prometheus-kernel", "crates/prometheus-sdk",
    "crates/prometheus-net", "crates/prometheus-cli", "crates/prometheus-testkit",
]
# Plain `cargo build` and `cargo test` at the root keep covering everything, as today.
default-members = [
    ".",
    "crates/prometheus-core", "crates/prometheus-crypto", "crates/prometheus-wire",
    "crates/prometheus-capability", "crates/prometheus-wraps", "crates/prometheus-store",
    "crates/prometheus-verifier", "crates/prometheus-kernel", "crates/prometheus-sdk",
    "crates/prometheus-net", "crates/prometheus-cli", "crates/prometheus-testkit",
]

[workspace.package]
version = "0.1.0"
edition = "2021"
rust-version = "1.85"
license = "MIT"
publish = false
authors = ["Jason Gale / PolicyLab-2"]

[workspace.dependencies]
# Exactly today's versions and features. Phase 0 changes no versions.
anyhow = "1"
base64 = "0.22"
biscuit-auth = "6.0"
chrono = { version = "0.4", features = ["serde"] }
clap = { version = "4", features = ["derive"] }
ed25519-dalek = "2.2"
fips204 = "0.4"
hex = "0.4"
rcgen = { version = "=0.13.2", default-features = false, features = ["pem", "crypto", "ring"] }
rustls = { version = "=0.23.23", default-features = false, features = ["std", "tls12", "ring"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sha2 = "0.10"
tempfile = "3"
thiserror = "2"
time = "=0.3.41"
ulid = { version = "1", features = ["serde"] }
webpki-roots = "=0.26.8"
x509-parser = "=0.16.0"
prometheus-core = { path = "crates/prometheus-core" }
prometheus-crypto = { path = "crates/prometheus-crypto" }
prometheus-wire = { path = "crates/prometheus-wire" }
prometheus-capability = { path = "crates/prometheus-capability" }
prometheus-wraps = { path = "crates/prometheus-wraps" }
prometheus-store = { path = "crates/prometheus-store" }
prometheus-verifier = { path = "crates/prometheus-verifier" }
prometheus-kernel = { path = "crates/prometheus-kernel" }
prometheus-sdk = { path = "crates/prometheus-sdk" }
prometheus-net = { path = "crates/prometheus-net" }
prometheus-cli = { path = "crates/prometheus-cli" }
prometheus-testkit = { path = "crates/prometheus-testkit" }

[package]
name = "prometheus_identity"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
license.workspace = true
publish.workspace = true
description = "Prometheus laboratory prototype for agent identity. This is not Sanctum product source of truth. This is not a Cyera product."

[lib]
name = "prometheus_identity"
path = "src/lib.rs"

[[bin]]
name = "prometheus"
path = "src/main.rs"   # after wave 3: fn main() -> ExitCode { prometheus_cli::main() }
```

`chrono` with default features is what the code uses today. If Phase 0 cannot build `prometheus-core` as `no_std` with `chrono` and `serde_json` limited to their `alloc` features, the core keeps `std` and the target becomes Phase 3, together with the `Timestamp` type in section 4.2. Phase 0 records which way it went.

### 4.2 `prometheus-core`: types, time, labels, errors

```rust
// crates/prometheus-core/src/lib.rs
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;

pub mod records;      // moved verbatim from src/records.rs, except: new_identifier() moves to prometheus-kernel
                      // (no randomness in core), and Issuer::accepted_issuer_public_keys_for_verify(), which reads
                      // the wall clock and is called only from kernel.rs tests, stays behind core's "std" feature.
pub mod error;        // moved from src/error.rs: same variants, same Display text; Io and Json behind "std".
pub mod presentation; // Presentation, presentation_message, require_presentation_fields,
                      // LABORATORY_PRESENTATION_WINDOW_SECONDS (moved from src/presentation.rs).
pub mod receipt;      // DecisionReceipt, CheckDecision, DecisionReceipt::canonical_message (moved from kernel.rs);
                      // decision_receipt_message (moved from tokens.rs).
pub mod challenge;    // holder_challenge_message, verifier_challenge_message (moved from tokens.rs).
pub mod tree_head;    // SignedTreeHead, signed_tree_head_message (moved from src/log_tree_head.rs).
pub mod token_facts;  // TokenFacts (moved from tokens.rs); facts only, no Biscuit dependency.
pub mod label;        // safe-label alphabet and scope order (section below).
pub mod time;         // Timestamp (proposed).
pub mod rules;        // 4.3
pub mod delegation;   // 4.3
pub mod decision;     // 4.3
pub mod replay;       // 4.4
pub mod threshold;    // 4.4
pub mod merkle;       // 4.4
pub mod crypto;       // 4.5 (traits only)
pub mod ports;        // 4.5 (traits only)
```

```rust
// crates/prometheus-core/src/label.rs
/// Non-empty ASCII over [A-Za-z0-9_./-]: the alphabet of kernel.rs require_safe_label.
/// Every free-text field that enters a v1 signed concatenation must satisfy this,
/// including Instance.owner, AgentType.owner, and Chain.attenuated_by (fix for plan F3).
pub fn is_safe_label(value: &str) -> bool;
pub fn require_safe_label(value: &str, field_name: &str) -> crate::error::Result<()>; // same text as today
/// records.rs semantics, unchanged: equal, or a child path under "/" or ".".
pub fn is_narrower_or_equal(new_value: &str, old_value: &str) -> bool;
pub fn is_strictly_narrower(new_value: &str, old_value: &str) -> bool;
pub fn audience_within_authorization_limit(audience: &str, authorization_limit: &str) -> bool;
pub fn allowed_intents_within_stored(new_intents: &[String], stored_intents: &[String]) -> bool;
```

```rust
// crates/prometheus-core/src/time.rs  (proposed; used by rules that proofs target)
/// Seconds and nanoseconds since the Unix epoch, UTC. The derived order equals chrono's
/// DateTime<Utc> order, so comparisons keep today's exact precision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp { pub secs: i64, pub nanos: u32 }
impl Timestamp {
    /// RFC 3339, seconds precision, "Z" suffix: the form every v1 concatenation uses.
    /// Must equal chrono's to_rfc3339_opts(SecondsFormat::Secs, true) (golden-tested).
    pub fn rfc3339_seconds(&self) -> alloc::string::String;
}
```

```rust
// crates/prometheus-core/src/error.rs
// Moved verbatim. The tests match on Display substrings, so text is part of the contract.
pub enum Error { Io(/* std only */), Json(/* std only */), Kernel(String), Biscuit(String), Crypto(String), Denied(String) }

/// Proposed for v2 wire responses only. v1 paths keep returning Denied(String).
#[non_exhaustive]
pub enum RefusalCode {
    MissingHolderProof, ChallengeMissing, ChallengeSpent, ChallengeExpired,
    InstanceRevoked, InstanceExpired, CapabilityRevoked, CapabilityExpired,
    ScopeExceeded, IntentNotAllowed, ActAuthorityMismatch, DepthExceeded,
    IssuerSealed, UntrustedSignature, ThresholdNotMet, StaleFeed, AcceptedKill,
    Malformed,
}
```

### 4.3 `prometheus-core`: persist rules, delegation, and the decision

```rust
// crates/prometheus-core/src/rules.rs
// Pure forms of the freeze checks inside store.rs save_*. Ok(()) iff persisting `next`
// over `stored` raises no authority. Error text equals today's store.rs messages.
pub fn agent_type_persist(stored: &AgentType, next: &AgentType) -> Result<()>;
pub fn instance_persist(stored: &Instance, next: &Instance) -> Result<()>;
pub fn capability_persist(stored: &Capability, next: &Capability) -> Result<()>;
pub fn chain_persist(stored: &Chain, next: &Chain) -> Result<()>;
/// `signed` is replayed state (4.4), never the unsigned issuer.json.
pub fn issuer_persist(stored: &Issuer, next: &Issuer, signed: &crate::replay::IssuerState) -> Result<()>;
```

```rust
// crates/prometheus-core/src/delegation.rs
pub struct SpawnInput<'a> {
    pub parent_instance: &'a Instance,
    pub parent_capability: &'a Capability,
    pub parent_chain: &'a Chain,
    pub agent_type: &'a AgentType,
    pub intent: &'a str,
    pub audience: &'a str,
    pub on_behalf_of: Option<&'a str>,
    pub now: Timestamp,
}
pub struct ChildBounds {
    pub hop_index: u32,
    /// <= min(parent instance expires, parent capability expires): the fix for plan F2.
    pub expires: Timestamp,
    pub on_behalf_of: String,
}
pub fn spawn_bounds(input: &SpawnInput<'_>) -> Result<ChildBounds>;
pub fn attenuate_bounds(parent: &Capability, parent_chain: &Chain, agent_type: &AgentType,
                        audience: &str, intent: Option<&str>, now: Timestamp) -> Result<ChildBounds>;
// Moved from kernel.rs (free functions today):
pub fn require_child_act_authority_compatible(parent_on_behalf_of: &str, child_on_behalf_of: &str) -> Result<()>;
pub fn require_named_act_authority(on_behalf_of: Option<&str>) -> Result<&str>;
pub fn require_child_capability_expiry_not_after_parent(child_expires: DateTime<Utc>,
                                                        parent_expires: DateTime<Utc>) -> Result<()>;
```

```rust
// crates/prometheus-core/src/decision.rs
// The guard sequence of kernel.rs evaluate_check + evaluate_capability, as one pure function.
pub struct ActRequest<'a> {
    pub instance_id: &'a str,
    pub capability_id: Option<&'a str>,
    pub intent: &'a str,
    pub audience: &'a str,
    pub on_behalf_of: Option<&'a str>,
    pub now: Timestamp,
}
/// Outcomes of checks the caller already ran (signatures, token, holder proof, nonce).
/// `decide` refuses unless every outcome is the verified variant. Proof K4 (plan 9.2) checks this.
pub enum Checked<T> { Verified(T), Missing, Invalid(String) }
pub struct VerifiedFacts<'a> {
    pub instance: Checked<&'a Instance>,
    pub capability: Checked<&'a Capability>,
    pub agent_type: Checked<&'a AgentType>,
    pub chain_path: Checked<&'a [Chain]>,           // the capability's chain up to the root
    pub token: Checked<TokenFacts>,                 // facts agree with the record and the token authorizes
    pub holder_proof: Checked<()>,
    pub challenge: Checked<()>,                     // present, unspent, inside its window
    pub killed: &'a dyn KillView,                   // from replay (4.4)
    pub issuer_sealed: bool,
}
pub trait KillView {
    fn instance_killed(&self, instance_id: &str) -> bool;
    fn capability_killed(&self, capability_id: &str) -> bool;
    fn revoke_identifier_killed(&self, revoke_identifier: &str) -> bool;
}
pub enum Decision { Allow, Refuse { code: RefusalCode, reason: String } }
pub fn decide(request: &ActRequest<'_>, facts: &VerifiedFacts<'_>) -> Decision;
```

### 4.4 `prometheus-core`: replay, threshold counting, Merkle

```rust
// crates/prometheus-core/src/replay.rs  (proposed; replaces the overlays in store.rs load_issuer/load_instance)
/// Typed meaning of one log line. v1 is parsed by prometheus-wire from LogEvent.operation and
/// LogEvent.note (today's store.rs note parsers); v2 lines carry typed payloads.
pub enum EventKind {
    Mint, BirthWrite, Spawn, Attenuate,
    KillInstance { instance_id: String, killed_instance_ids: Vec<String>, killed_capability_ids: Vec<String> },
    KillCapability { capability_id: String, revoke_identifier: Option<String>, killed_capability_ids: Vec<String> },
    IssuerRotate { previous_public_key: String, current_public_key: String, kill_date: Timestamp },
    IssuerMemberAdd { public_key: String },
    IssuerThreshold { threshold_n: u32 },
    IssuerVerifyThreshold { verify_threshold_n: u32 },
    IssuerSeal { kill_date: Timestamp },
    SealAccept { sealed_public_key: String, kill_date: Timestamp },
    PreviousKeyAccept { previous_public_key: String, kill_date: Timestamp },
    Challenge { instance_id: String, nonce: String, expires: Timestamp },
    ChallengeSpent { instance_id: String, nonce: String },
    Decision { operation: String, result: String },
    Other { operation: String },
}
/// One line as prometheus-wire parsed it. Core never parses JSON.
pub struct RawLine<'a> {
    pub raw_sha256: [u8; 32],                    // SHA-256 of the raw line: the next line's previous_line_hash
    pub previous_line_hash_hex: &'a str,
    pub line_hash_hex: &'a str,                  // recomputed by wire from the canonical form
    pub issuer_public_key_hex: &'a str,
    pub signatures: &'a [IssuerMemberSignature], // legacy single signature already folded in
    pub declared_threshold_n: u32,
    pub kind: EventKind,
    pub timestamp: Timestamp,
}
pub struct IssuerState { /* trust set, threshold_n, verify_threshold_n, seal, previous keys,
                            accepted seals and previous keys, killed sets, open challenges, head */ }
impl IssuerState {
    /// Start from a pinned genesis: the initial current key and the envelope key from init.
    pub fn genesis(initial_public_key_hex: &str, envelope_public_key_hex: &str) -> Self;
    /// Verify `line` under the trust set and threshold in force BEFORE it, then apply it.
    /// v1 (frozen, `IssuerKeyHistory::replay_line` today): declared_threshold_n must be >=
    /// the replayed threshold (never decrease). The line must carry at least that many
    /// distinct trusted signatures. After it counts, the replayed threshold becomes the
    /// declared value. Operators raise n by writing an `issuer_threshold` line that
    /// *declares the new n* and is signed at that n.
    /// Proposed Phase 2 / v2 encoding: declared_threshold_n != self.threshold_n() is
    /// refused on ordinary lines; EventKind::IssuerThreshold is the only way to raise n.
    /// v1 logs do not work that way. Do not change v1 replay to equality.
    /// Also refuse when: previous_line_hash does not chain; fewer than declared_threshold_n
    /// distinct trusted signatures; threshold_n or verify_threshold_n would decrease;
    /// a seal or previous-key kill date would move later. This closes plan F1.
    pub fn apply(&mut self, line: &RawLine<'_>, verifier: &dyn SignatureVerifier) -> Result<()>;
    pub fn trust_set_at(&self, now: Timestamp) -> TrustSet;
    pub fn threshold_n(&self) -> u32;
    pub fn verify_threshold_n(&self) -> u32;
    pub fn seal(&self) -> Option<Timestamp>;
    pub fn kills(&self) -> &dyn crate::decision::KillView;
}
```

```rust
// crates/prometheus-core/src/threshold.rs
// Generalized from src/threshold.rs (counting half) and tokens.rs (record-signature checks):
// verification and time become parameters so proof K6 can treat verification as an arbitrary
// predicate. These are new signatures. The facade keeps today's exact signatures (no verifier
// argument, DateTime<Utc>) as thin wrappers that plug in ML-DSA and convert the time.
pub struct TrustSet { /* deduplicated keys; the envelope key is never a member */ }
pub fn collect_member_signatures(issuer_signatures: &[IssuerMemberSignature], legacy_public_key_hex: &str,
                                 legacy_signature_hex: &str) -> Vec<IssuerMemberSignature>;
pub fn count_valid_threshold_signatures(signatures: &[IssuerMemberSignature], message: &str,
                                        trusted: &TrustSet, envelope_public_key_hex: &str,
                                        verifier: &dyn SignatureVerifier) -> u32;
pub fn require_threshold_signatures(/* today's arguments */, verifier: &dyn SignatureVerifier) -> Result<()>;
pub fn trusted_keys_for_record_threshold(issuer: &Issuer, now: Timestamp) -> TrustSet;
// Record-signature checks moved from tokens.rs, verifier injected. prometheus-store calls them at
// persist and prometheus-kernel calls them at act, so they must live below both:
pub fn issuer_key_trusted_for_record_signature(issuer: &Issuer, public_key_hex: &str, now: Timestamp) -> bool;
pub fn require_trusted_instance_issuer_signature(instance: &Instance, issuer: &Issuer, now: Timestamp,
                                                 verifier: &dyn SignatureVerifier) -> Result<()>;
// ... and the same for capability, agent type, and chain.
```

```rust
// crates/prometheus-core/src/merkle.rs
pub trait Digest32 { fn digest(&self, bytes: &[u8]) -> [u8; 32]; }
pub mod v1 {
    // Byte-identical to log_proof.rs: leaves are line_hash hex strings; a parent is
    // SHA-256 over the UTF-8 of left hex + right hex; pad to a power of two with
    // EMPTY_PREVIOUS_LINE_HASH; a single leaf is its own root.
    pub fn merkle_root_from_line_hashes(line_hashes: &[String], h: &dyn Digest32) -> Result<IssuanceLogMerkleRoot>;
    pub fn prove_inclusion(line_hashes: &[String], line_hash: &str, h: &dyn Digest32) -> Result<IssuanceLogInclusionProof>;
    pub fn check_inclusion_proof(proof: &IssuanceLogInclusionProof, expected_root: &str, h: &dyn Digest32) -> Result<()>;
}
pub mod v2 {
    // Proposed: leaf = H(0x00 || line_hash), node = H(0x01 || left || right); consistency proofs
    // between tree sizes (plan 6.5); proofs carry the tree size, and the verifier checks the path length.
    pub fn root(leaves: &[[u8; 32]], h: &dyn Digest32) -> [u8; 32];
    pub fn verify_inclusion(leaf: &[u8; 32], index: u64, tree_size: u64, path: &[[u8; 32]], root: &[u8; 32], h: &dyn Digest32) -> bool;
    pub fn verify_consistency(old_size: u64, old_root: &[u8; 32], new_size: u64, new_root: &[u8; 32], path: &[[u8; 32]], h: &dyn Digest32) -> bool;
}
```

### 4.5 `prometheus-core`: cryptography and storage traits

```rust
// crates/prometheus-core/src/crypto.rs  (traits and identifiers only; no implementations)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum AlgorithmId {
    MlDsa44, MlDsa65, MlDsa87,                         // FIPS 204: Tier 1
    SlhDsaSha2_128s, SlhDsaSha2_192s, SlhDsaSha2_256s, // FIPS 205: Tier 0
    Ed25519,                                           // classical: transition and legacy only
    HmacSha256, Blake3Keyed,                           // 256-bit symmetric: Tier 2
}
pub enum Family { ModuleLattice, StatelessHash, Classical, Symmetric }
impl AlgorithmId {
    /// IANA and JOSE names: "ML-DSA-65", "SLH-DSA-SHA2-192s", "Ed25519", "hmac-sha256", ...
    pub const fn name(self) -> &'static str;
    pub const fn family(self) -> Family;
    pub const fn max_signature_len(self) -> usize;     // never above MAX_SIGNATURE_BYTES
}
pub const MAX_SIGNATURE_BYTES: usize = 32 * 1024;      // room for SLH-DSA-SHA2-256s (plan 7.5 slot 1)
pub struct PublicKey { pub algorithm: AlgorithmId, pub bytes: alloc::vec::Vec<u8> }
pub struct Signature { pub algorithm: AlgorithmId, pub bytes: alloc::vec::Vec<u8> }
/// v1 issuer keys are untagged hex. They mean ML-DSA-65 by rule (legacy profile).
pub fn legacy_v1_issuer_key(public_key_hex: &str) -> crate::error::Result<PublicKey>;

pub trait SignatureVerifier {
    fn verify(&self, key: &PublicKey, message: &[u8], signature: &Signature) -> crate::error::Result<()>;
}
pub trait Signer {
    fn public_key(&self) -> &PublicKey;
    fn sign(&self, message: &[u8]) -> crate::error::Result<Signature>;
}
/// Domain strings are mandatory: never reuse a key across protocols or directions.
pub trait Mac {
    fn algorithm(&self) -> AlgorithmId;
    fn tag(&self, domain: &str, message: &[u8]) -> [u8; 32];
    fn verify(&self, domain: &str, message: &[u8], tag: &[u8]) -> bool; // constant-time comparison
}
pub struct Secret(/* zeroize-on-drop bytes; no Debug, Display, or Serialize */);
```

```rust
// crates/prometheus-core/src/ports.rs  (traits only; prometheus-store implements them)
pub trait EventLog {
    /// Append one sealed line. Exactly one writer per data directory (WriterLock).
    fn append(&self, sealed_line: &str) -> Result<u64>;
    /// Raw lines from `index`. Callers verify through replay; nothing here is trusted.
    fn read_from(&self, index: u64) -> Result<alloc::vec::Vec<alloc::string::String>>;
    fn len(&self) -> Result<u64>;
}
pub trait RecordCache {
    fn load_agent_type(&self, id: &str) -> Result<Option<AgentType>>;
    fn load_instance(&self, id: &str) -> Result<Option<Instance>>;
    fn load_capability(&self, id: &str) -> Result<Option<Capability>>;
    fn load_chain(&self, capability_id: &str) -> Result<Option<Chain>>;
    fn save_agent_type(&self, record: &AgentType) -> Result<()>;
    fn save_instance(&self, record: &Instance) -> Result<()>;
    fn save_capability(&self, record: &Capability) -> Result<()>;
    fn save_chain(&self, record: &Chain) -> Result<()>;
    fn list_instances(&self) -> Result<alloc::vec::Vec<Instance>>;
    fn list_capabilities(&self) -> Result<alloc::vec::Vec<Capability>>;
    fn list_chains(&self) -> Result<alloc::vec::Vec<Chain>>;
    fn list_agent_types(&self) -> Result<alloc::vec::Vec<AgentType>>;
}
pub enum SecretSlot { IssuerCurrent, CapabilityRoot, InStoreMember { public_key_prefix: String },
                      OutsideMember { path: String }, LabHolder { instance_id: String } }
pub trait SecretStore {
    fn load(&self, slot: &SecretSlot) -> Result<crate::crypto::Secret>;
    fn store(&self, slot: &SecretSlot, secret: &crate::crypto::Secret) -> Result<()>; // 0600, atomic rename
}
pub trait WriterLock { type Guard; fn lock_writer(&self) -> Result<Self::Guard>; }
```

### 4.6 `prometheus-crypto`

```rust
// crates/prometheus-crypto/src/lib.rs
pub mod ml_dsa;   // moved from src/issuer_crypto.rs, names unchanged: LABORATORY_ISSUER_CRYPTO_PROFILE,
                  // CLASSICAL_ONLY_ISSUER_CRYPTO_PROFILE, ModuleLatticeKeyPair, generate_module_lattice_key_pair,
                  // sign_with_module_lattice_secret, verify_module_lattice_signature,
                  // public_key_hexadecimal_from_secret, public_key_matches_secret,
                  // require_issuer_identity_root_is_module_lattice, require_module_lattice_public_key,
                  // require_not_classical_only_issuer_profile, is_classical_only_issuer_profile.
                  // Plus MlDsa65Fips204 implementing core::crypto::SignatureVerifier and Signer.
pub mod ed25519;  // holder keys: sign_holder_challenge, verify_holder_signature (moved from tokens.rs), and the
                  // single bytes_32_from_hexadecimal that today exists three times (tokens.rs, svid.rs, wimse.rs).
pub mod sha256;   // Sha256 implementing core::merkle::Digest32; sha256_hexadecimal (moved from log_chain.rs).
pub mod member;   // sign_message_with_member_secrets, first_signature_hex, signature_hex_for_public_key
                  // (moved from src/threshold.rs signing half).
pub mod registry; // pub fn verifier_for(algorithm: AlgorithmId) -> Option<&'static dyn SignatureVerifier>;
// Phase 2, behind features, each added by a contract-change PR (plan 7.8):
//   "aws-lc"  -> ML-DSA-44/65/87 signer and verifier on aws-lc-rs 1.20.0 (production; "fips" passthrough)
//   "slh-dsa" -> SLH-DSA-SHA2-128s/192s on fips205 0.5.0 or slh-dsa 0.2.0 (Tier 0)
//   "mac"     -> HmacSha256 (hmac 0.13.0) and Blake3Keyed (blake3 1.8.9); hkdf 0.13.0 derivation
```

### 4.7 `prometheus-wire`

```rust
// crates/prometheus-wire/src/lib.rs
pub mod names {
    // Protocol constants, moved here in Phase 0 to break the host.rs <-> runtime_check.rs cycle.
    pub const LABORATORY_PUBLIC_CHECK_NAME: &str = "check.prestigeworldwide.digital"; // locked name (NAMING.md)
    pub const LABORATORY_LOOPBACK_BIND: &str = "127.0.0.1";
    pub const WELL_KNOWN_CHECK_PATH: &str = "/.well-known/prometheus-check";      // protocol constant
}
pub mod log_v1 {
    // Moved from src/log_chain.rs, byte-identical. Hashing goes through core::merkle::Digest32.
    pub const EMPTY_PREVIOUS_LINE_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    pub fn previous_line_hash_of(previous_raw_line: Option<&str>) -> String;
    pub fn line_hash_content(event: &LogEvent) -> Result<String>;   // the hash input; frozen
    pub fn seal_log_event(event: &mut LogEvent, previous_raw_line: Option<&str>) -> Result<String>;
    pub fn verify_issuance_log_text_with_threshold(/* today's arguments */) -> Result<()>; // replaced by replay in Phase 0a
    pub fn issuance_log_line_hashes(text: &str, trusted_keys: &[String]) -> Result<Vec<String>>;
    /// Parse one raw line into the typed form core::replay consumes, including the v1 note parsers
    /// moved from store.rs (member_public_key_from_member_add_note, previous_key_and_kill_date_from_rotate_note,
    /// sealed_key_and_kill_date_from_accept_note, and the issuer.kill_date and verify_threshold_n prefixes).
    pub fn parse_line(raw: &str) -> Result<OwnedRawLine>;
}
pub mod presentation_json {
    pub fn parse_presentation_json(text: &str) -> Result<Presentation>;   // moved from presentation.rs
    /// serde_json::to_string_pretty(presentation) + "\n": the bytes hashed into the SVID URI,
    /// the WIT `sub`, and Content-Digest (kernel.rs present_x509_svid, present_wimse). Frozen.
    pub fn presentation_document_bytes(presentation: &Presentation) -> Result<String>;
}
pub mod tree_head_json { pub fn parse_signed_tree_head_json(text: &str) -> Result<SignedTreeHead>; }
pub mod bundles {
    // Moved from kill_bundle.rs, seal_bundle.rs, act_bundle.rs: KillDocument, KillBundle, SealDocument, SealBundle,
    // ActBundle, the file-name constants, write_* and load_*, require_kill_document_agrees_with_line,
    // require_seal_document_agrees_with_line, line_hash_from_bound_issuance_log_line.
}
pub mod http_v1 {
    // The request and response bodies that are private structs in host.rs today (CheckRequest,
    // CheckSvidRequest, CheckWimseRequest, BirthRequest, SpawnRequest, KillRequest, ...). Moved with field
    // names unchanged, because the operator pages and see-walk scripts post these exact JSON shapes.
}
pub mod v2 {
    // Proposed. JSON for transport, with the v2 canonical encoding for signing:
    //   domain tag || 0x00 || version byte || length-prefixed fields (plan 7.5 slot 3)
    pub struct TaggedKey { pub alg: String /* AlgorithmId::name */, pub key: String /* base64url */ }
    pub struct TaggedSignature { pub alg: String, pub kid: String /* key thumbprint */, pub sig: String }
    pub struct TrustBundleManifest {
        pub trust_domain: String,
        pub sequence: u64,                     // strictly increasing
        pub not_before: String, pub not_after: String,
        pub issuer_keys: Vec<TaggedKey>,       // Tier 1 key set for this domain
        pub issuance_threshold: u32,
        pub min_hash_based_signatures: u32,    // mixed-algorithm policy (plan 7.5 slot 6)
        pub verify_threshold_n: u32,
        pub feed_endpoints: Vec<String>,
        pub max_staleness_seconds: u32,
        pub require_post_quantum: bool,
        pub allowed_algorithms: Vec<String>,
        pub root_signatures: Vec<TaggedSignature>, // Tier 0: SLH-DSA, k of n
    }
    pub struct Checkpoint { pub tree_size: u64, pub root: String, pub previous_checkpoint: String,
                            pub issued_at: String, pub signatures: Vec<TaggedSignature> }
    pub struct FeedPage { pub after: u64, pub lines: Vec<String>, pub inclusion: Vec<Vec<String>>,
                          pub checkpoint: Checkpoint, pub consistency: Vec<String> }
    pub struct EnrollChallenge { pub nonce: String, pub expires: String }
    pub struct EnrollRequest {                 // replaces issuer-side holder key generation (plan 6.3)
        pub parent_instance_id: String, pub parent_capability_id: String,
        pub owner: String, pub intent: String, pub audience: String, pub on_behalf_of: Option<String>,
        pub holder_public_key: TaggedKey,
        pub enrollment_nonce: String,
        pub proof_of_possession: TaggedSignature, // by the new holder key over nonce + request digest
        pub parent_holder_proof: TaggedSignature, // by the parent holder key over its challenge
    }
    pub struct LeaseGrant {
        pub lease_id: String, pub instance_id: String, pub capability_id: String,
        pub ancestor_instance_ids: Vec<String>, pub intent: String, pub audience: String,
        pub on_behalf_of: String, pub not_after: String, pub kill_epoch: u64,
    }
}
```

### 4.8 `prometheus-capability` and `prometheus-wraps`

```rust
// crates/prometheus-capability/src/lib.rs
pub mod biscuit_v1 {
    // Moved from tokens.rs, names unchanged: generate_keypair, keypair_from_private_hexadecimal,
    // public_key_from_hexadecimal, public_key_hexadecimal, private_key_hexadecimal, public_key_matches_secret,
    // mint_token, attenuate_token, authorize_token, extract_token_facts, require_token_facts_agree_with_record,
    // first_public_key_that_parses_token, revocation_identifier_list. laboratory_authorizer_limits stays private.
}
pub trait CapabilityEnvelope {
    fn mint(&self, claims: &MintClaims, expires: Timestamp) -> Result<(Vec<u8>, String /* revoke id */)>;
    fn attenuate(&self, parent: &[u8], audience: &str, intent: Option<&str>, expires: Timestamp) -> Result<(Vec<u8>, String)>;
    fn authorize(&self, token: &[u8], intent: &str, audience: &str, on_behalf_of: &str) -> Result<()>;
    fn facts(&self, token: &[u8]) -> Result<TokenFacts>;
    fn revocation_identifiers(&self, token: &[u8]) -> Result<Vec<String>>;
}
pub mod mac_lease {
    // Proposed, Tier 2 (plan 7.3 lever 2): tag = MAC(root, domain, lease fields);
    // caveat chain key[i+1] = MAC(key[i], caveat[i]); constant 32-byte tag at any depth.
    // Verification needs the vault's root secret. No third-party verification.
}
```

```rust
// crates/prometheus-wraps/src/lib.rs
pub mod svid_v1 {
    // Moved from svid.rs: LABORATORY_SPIFFE_TRUST_DOMAIN, LABORATORY_PRESENT_SPIFFE_PATH_PREFIX,
    // LABORATORY_SVID_LIFETIME_SECONDS, laboratory_svid_not_after, bound_spiffe_uri,
    // presentation_document_sha256_hex, X509SvidArtifact, emit_laboratory_x509_svid, require_laboratory_x509_svid.
    #[cfg(feature = "test-vectors")]
    pub fn emit_illegal_laboratory_x509_svid(/* today's arguments */) -> Result<String>;
}
pub mod wimse_v1 {
    // Moved from wimse.rs: constants, WimseArtifact, emit_laboratory_wit, require_laboratory_wimse,
    // content_digest_sha256, the laboratory signature input, base, sign, and require functions.
    #[cfg(feature = "test-vectors")]
    pub fn emit_illegal_laboratory_wit(/* today's arguments */) -> Result<String>;
}
pub mod httpsig {
    // RFC 9421 signature-base construction. v1 = laboratory_wimse_signature_base (frozen).
    // v2 components: @method @authority @target-uri content-digest workload-identity-token;created;expires;nonce
}
pub trait PresentationWrap {
    type Artifact;
    fn emit(&self, presentation_document: &[u8], presentation: &Presentation, now: Timestamp) -> Result<Self::Artifact>;
    /// Wrap checks only. Callers must still run present-verify: short life is not kill.
    fn verify_wrap(&self, artifact: &Self::Artifact, presentation_document: &[u8], now: Timestamp) -> Result<Presentation>;
}
// Phase 2 (N6): svid_v2 (ML-DSA-65 CA leaf on the holder key, rcgen 0.14.12) and
// wimse_v2 (RFC 9964 ML-DSA-65 WIT, thumbprint cnf, agent-signed requests). See plan 7.6.
```

### 4.9 `prometheus-store`, `prometheus-verifier`, `prometheus-kernel`

```rust
// crates/prometheus-store/src/lib.rs
pub struct Store { /* moved from src/store.rs; same public methods in Phase 1 */ }
// Phase 1 keeps today's behavior: save_* still runs freeze checks (now calling core::rules) and signs.
// Phase 2 moves signing and policy into prometheus-kernel, and Store becomes the core::ports implementation.
pub struct DataLayoutV1;
impl DataLayoutV1 {
    pub const ISSUER: &'static str = "issuer.json";
    pub const ISSUER_SECRET: &'static str = "issuer.secret";
    pub const CAPABILITY_ROOT_SECRET: &'static str = "biscuit.secret";
    pub const LOG: &'static str = "issuance.log";
    pub const DIRECTORIES: [&'static str; 5] = ["agent_types", "instances", "capabilities", "chains", "holders"];
}
pub fn export_issuer_backup(store: &Store, dest: &std::path::Path) -> Result<()>;      // moved
pub fn restore_issuer_backup(backup: &std::path::Path, dest_root: &std::path::Path) -> Result<()>; // moved
pub struct FileWriterLock; // proposed: advisory lock on the data directory (single writer; plan B6)
```

```rust
// crates/prometheus-verifier/src/lib.rs
// Phase 1: the Store B checks inside kernel.rs, as functions over a view, called by Kernel.
pub trait VerifierView {
    fn accepted_issuer_public_keys_at(&self, now: Timestamp) -> Vec<String>;
    fn verify_threshold_n(&self) -> u32;
    fn has_accepted_sealed_issuer(&self, public_key_hex: &str) -> bool;
    fn is_previous_issuer_key_past_kill_date(&self, public_key_hex: &str, now: Timestamp) -> bool;
    fn has_accepted_killed_instance(&self, instance_id: &str) -> bool;
    fn has_accepted_killed_capability(&self, capability_id: &str) -> bool;
    fn has_accepted_revoke_identifier(&self, revoke_identifier: &str) -> bool;
    fn local_death(&self, presentation: &Presentation) -> Result<bool>;   // refuse_if_local_death_for_presentation
}
/// The kernel.rs verify_presentation sequence: signature, verify threshold, accepted seal,
/// previous key past its kill date, accept list, expiry, accepted kills (self and ancestors), local death.
pub fn verify_presentation(presentation: &Presentation, view: &dyn VerifierView,
                           verifier: &dyn SignatureVerifier, now: Timestamp) -> Result<()>;
pub fn refuse_if_accepted_kill_for_act(receipt: &DecisionReceipt, view: &dyn VerifierView) -> Result<()>;
pub fn refuse_if_accepted_seal_for_act(receipt: &DecisionReceipt, view: &dyn VerifierView) -> Result<()>;

// Phase 2 (proposed): a verifier that owns no issuing material.
pub struct VerifierPolicy {
    pub verify_threshold_n: u32,
    pub max_staleness_seconds: u32,
    pub require_post_quantum: bool,
    pub allowed_algorithms: Vec<AlgorithmId>,
}
pub struct ChannelBinding { pub tls_exporter: [u8; 32] }   // RFC 8446 section 7.5, label fixed by contract
pub struct RequestParts<'a> { pub method: &'a str, pub authority: &'a str, pub target: &'a str, pub content_digest: &'a str }
pub struct Verifier { /* pinned manifest, replayed accepted-death log (MAC'd), sessions, leases */ }
impl Verifier {
    pub fn pin(&mut self, manifest: &TrustBundleManifest) -> Result<()>;
    pub fn apply_feed_page(&mut self, page: &FeedPage, now: Timestamp) -> Result<u64 /* new tree size */>;
    pub fn freshness(&self, now: Timestamp) -> Result<()>;  // refuses when older than max_staleness_seconds
    pub fn open_session(&mut self, presentation_document: &[u8], binding: &ChannelBinding,
                        holder_signature: &Signature, now: Timestamp) -> Result<LeaseGrant>;
    pub fn authorize(&mut self, lease_id: &str, request: &RequestParts<'_>, counter: u64,
                     tag: &[u8], now: Timestamp) -> Decision;
    pub fn end_sessions_for(&mut self, instance_or_ancestor_id: &str);
}
```

```rust
// crates/prometheus-kernel/src/lib.rs
// Moved from kernel.rs with every pub item unchanged: Kernel and all its pub methods (open,
// open_with_member_secrets, initialize, rotate_issuer_key, add_issuer_member_with_secret_path,
// set_issuer_threshold, set_verify_threshold, seal_issuer, add_agent_type, birth_write, spawn_child,
// mint_capability, attenuate_capability, verify_capability_decision, issue_holder_challenge,
// issue_verifier_challenge, sign_holder_nonce, check_tool_action, kill_capability, kill_instance,
// accept_issuer_public_key, accept_previous_issuer_key, verify_decision_receipt*, sign_issuance_log_tree_head,
// check_issuance_log_tree_head, build/export/accept act, kill, and seal bundles, present_capability,
// verify_presentation, present_x509_svid, verify_x509_svid, present_wimse, verify_wimse,
// decide_tool_action_after_verified_wimse, store_status, export_issuer_backup, restore_from_backup,
// restore_diagnostics, set_now_for_test), plus HolderProof, BirthWrite, SpawnWrite, HolderChallenge,
// VerifierChallenge, StoreStatus, RestoreDiagnostics, LABORATORY_ISSUER_ROTATE_KILL_AFTER_SECONDS.
pub use prometheus_core::records::*;   // so kernel code keeps `records::` paths
pub fn new_identifier() -> String;     // moved from records.rs (ULID; randomness stays out of core)
// Phase 2 (proposed) additions: enroll(EnrollRequest) for agent-held keys, feed publishing, and
// checkpoint signing for hot-path lines (plan 7.3 lever 2).
```

### 4.10 `prometheus-sdk`, `prometheus-net`, `prometheus-cli`

```rust
// crates/prometheus-sdk/src/lib.rs
pub mod runtime_v1 {
    // Moved from runtime_check.rs, names unchanged: LaboratoryRuntime, WellKnownCheckDocument, DocumentedPath,
    // RuntimePresent, SvidPresent, WimsePresent, OneShotOnRamp, RuntimeVerifierChallenge, AgentProcess,
    // AgentProcessAddActRequest, BeforeToolOutcome, act, before_tool, run_tool_only_when_allowed,
    // exit_code_for_runtime_act, gate_line_for_before_tool, one_shot_on_ramp, parse_well_known_document,
    // resolve_operator_pin, well_known_follow_payload, refuse_holder_secret_path, and the agent-process
    // line parsers. The public HTTPS client config moves with it (provider swap in Phase 2, plan 7.7).
}
pub mod holder {
    // Moved from holder_sign.rs: CHALLENGE_MESSAGE_ENVIRONMENT, sign_holder_proof, environment_challenge_message.
}
// Phase 2 (proposed), agent side:
pub struct AgentIdentity { /* holder key, never exported, never serialized */ }
impl AgentIdentity {
    pub fn generate(algorithm: AlgorithmId) -> Result<Self>;
    pub fn public_key(&self) -> &PublicKey;
    pub fn prove_possession(&self, challenge: &EnrollChallenge, request_digest: &[u8; 32]) -> Result<Signature>;
    pub fn bind_session(&self, binding: &ChannelBinding, presentation_hash: &[u8; 32]) -> Result<Signature>;
}
pub struct Session { /* lease, session MAC key derived from the exporter, counter */ }
impl Session {
    pub fn open(endpoint: &str, identity: &AgentIdentity, presentation_document: &[u8]) -> Result<Self>;
    /// Returns the RFC 9421 Signature-Input and Signature values (hmac-sha256) plus the lease ID and counter.
    pub fn authorize_request(&mut self, request: &RequestParts<'_>) -> Result<RequestAuth>;
    pub fn lease(&self) -> &LeaseGrant;
}
// Phase 2 (proposed), proxy-vault side (SanctumAI embeds this):
pub struct VaultGuard { /* prometheus_verifier::Verifier + feed client + decision log */ }
impl VaultGuard {
    pub fn open_session(&mut self, binding: &ChannelBinding, presentation_document: &[u8],
                        holder_signature: &Signature) -> Result<LeaseGrant>;
    pub fn authorize(&mut self, request: &RequestParts<'_>, auth: &RequestAuth) -> VaultDecision;
    pub fn quarantine(&mut self, instance_id: &str);   // immediate local refuse; also files a kill request
}
pub struct VaultDecision { pub allowed: bool, pub refusal: Option<RefusalCode>, pub scope: Option<UpstreamScope> }
/// Verified facts the vault maps to an upstream credential scope. The mapping itself is Sanctum-side policy.
pub struct UpstreamScope {
    pub instance_id: String, pub ancestor_instance_ids: Vec<String>, pub capability_id: String,
    pub intent: String, pub audience: String, pub on_behalf_of: String,
    pub not_after: Timestamp, pub kill_epoch: u64,
}
```

```rust
// crates/prometheus-net/src/lib.rs
pub mod host_v1 {
    // Moved from host.rs, names unchanged: HostMode, host_mode_from_flags, prepare_host_store, run_host,
    // run_host_from_flags, serve_loopback_listener, serve_loopback_listener_with_mode, check_request_from_json,
    // check_svid_request_from_json, check_wimse_request_from_json, laboratory_well_known_check_document.
    // LABORATORY_LOOPBACK_BIND and LABORATORY_PUBLIC_CHECK_NAME are re-exported from prometheus_wire::names.
}
pub mod routes_v1 {
    /// Frozen: GET /.well-known/prometheus-check is a protocol constant (NAMING.md, 26 August 2026).
    pub use prometheus_wire::names::WELL_KNOWN_CHECK_PATH;
    /// Exactly host.rs check_only_path_allowed today.
    pub const CHECK_ONLY: &[(&str, &str)] = &[
        ("GET", "/"), ("GET", "/health"), ("GET", "/.well-known/prometheus-check"),
        ("POST", "/check-svid"), ("POST", "/check-wimse"), ("POST", "/verifier-challenge"),
        ("POST", "/issuer-accept"), ("POST", "/kill-accept"), ("POST", "/seal-accept"),
        ("POST", "/previous-key-accept"), ("POST", "/act-accept"),
    ];
    // ISSUING: every path handle_client serves today, as listed in run_host_with_mode's startup message.
}
pub mod console { /* INTERFACE_HTML (moved from interface.rs) and OPERATOR_PAGE_HTML (moved from operator_page.rs) */ }
// Phase 2 (proposed): tls (aws-lc-rs provider, X25519MLKEM768, mutual TLS, exporter), feed
// (GET /prometheus/feed?after=<tree_size>), enroll and kill-request endpoints, a bounded worker pool.
```

```rust
// crates/prometheus-cli/src/lib.rs
/// Today's main.rs `fn run() -> Result<ExitCode>` and `fn main() -> ExitCode`, with the clap command
/// tree unchanged. scripts/*.sh and the see-walk drivers depend on every command and flag.
pub fn main() -> std::process::ExitCode;
```

### 4.11 The facade `prometheus_identity`

Each historical module becomes a shim file in `src/` that re-exports from its new home. A workstream edits only the shim files it owns, so `src/lib.rs` never changes after Phase 0.

| Facade path | Re-exports from (end of Phase 1) |
|---|---|
| `prometheus_identity::records` | `prometheus_core::records` (+ `label` helpers, `prometheus_kernel::new_identifier`) |
| `prometheus_identity::error`, `Error`, `Result` | `prometheus_core::error` |
| `prometheus_identity::presentation`, `Presentation` | `prometheus_core::presentation` + `prometheus_wire::presentation_json` + `verify_presentation_signature` from `prometheus_crypto` |
| `prometheus_identity::log_tree_head` | `prometheus_core::tree_head` + `prometheus_wire::tree_head_json` |
| `prometheus_identity::log_proof` | `prometheus_core::merkle::v1` with SHA-256 plugged in |
| `prometheus_identity::log_chain` | `prometheus_wire::log_v1` + `prometheus_crypto::sha256` |
| `prometheus_identity::threshold` | `prometheus_core::threshold` (ML-DSA verifier plugged in) + `prometheus_crypto::member` |
| `prometheus_identity::issuer_crypto` | `prometheus_crypto::ml_dsa` |
| `prometheus_identity::tokens` | `prometheus_capability::biscuit_v1` + `prometheus_crypto::ed25519` + `prometheus_core::{challenge, receipt, threshold}` (record-signature checks, ML-DSA verifier plugged in) |
| `prometheus_identity::kill_bundle`, `seal_bundle`, `act_bundle` | `prometheus_wire::bundles` |
| `prometheus_identity::svid`, `X509SvidArtifact` | `prometheus_wraps::svid_v1` |
| `prometheus_identity::wimse`, `WimseArtifact` | `prometheus_wraps::wimse_v1` |
| `prometheus_identity::store` | `prometheus_store` |
| `prometheus_identity::kernel`, `Kernel` and the other root re-exports | `prometheus_kernel` |
| `prometheus_identity::runtime_check` | `prometheus_sdk::runtime_v1` |
| `prometheus_identity::holder_sign` | `prometheus_sdk::holder` |
| `prometheus_identity::host` | `prometheus_net::host_v1` (+ `prometheus_wire::names` for the two public constants) |
| `prometheus_identity::interface`, `operator_page` | `prometheus_net::console` |

---

## 5. Dependency graph

Crates sit in layers. A crate may depend only on crates in lower layers, and only on the ones listed. The graph is strictly acyclic.

```text
layer 7   prometheus_identity (facade + `prometheus` bin)
layer 6   prometheus-cli
layer 5   prometheus-net
layer 4   prometheus-sdk
layer 3   prometheus-kernel
layer 2   prometheus-verifier
layer 1   prometheus-capability   prometheus-wraps   prometheus-store
layer 0b  prometheus-crypto       prometheus-wire
layer 0a  prometheus-core
```

| Crate | May depend on (normal dependencies) | May dev-depend on |
|---|---|---|
| `prometheus-core` | no workspace crate | none |
| `prometheus-crypto` | core | none |
| `prometheus-wire` | core | crypto (SHA-256 in tests) |
| `prometheus-capability` | core, crypto, wire | none |
| `prometheus-wraps` | core, crypto, wire | none |
| `prometheus-store` | core, crypto, wire | none |
| `prometheus-verifier` | core, crypto, wire, wraps, capability | none |
| `prometheus-kernel` | core, crypto, wire, capability, wraps, store, verifier | none (its fixtures live in its own `fixtures` module) |
| `prometheus-sdk` | core, crypto, wire, wraps, capability, verifier | kernel, testkit |
| `prometheus-net` | core, crypto, wire, verifier, kernel, sdk | testkit |
| `prometheus-cli` | every crate above | testkit |
| `prometheus_identity` | every crate above | testkit |
| `prometheus-testkit` | core, crypto, wire, capability, wraps, store, verifier, kernel | none |

What the table rules out:

- **The SDK never links the issuing kernel or the store.** That holds as soon as `CheckDecision` moves to core and the protocol constants move to `prometheus-wire::names` in Phase 0, because those are the only kernel and host items `runtime_check.rs` production code uses. So agents and vaults can never open a data directory or mint.
- **No crate below the kernel uses `prometheus-testkit`.** The testkit depends on the kernel, and a dev-dependency back onto it would link two copies of the crate under test. Lower crates test with their own pure fixtures. `prometheus-kernel` keeps today's shared test helpers in a `fixtures` module behind `#[cfg(any(test, feature = "test-fixtures"))]`, which the testkit enables.

Enforcement:

- Cargo rejects cycles among normal dependencies, but it allows a crate to dev-depend on a crate that depends on it, and that would produce two copies of the crate in its own tests. CI therefore checks `cargo metadata` against the table above, including dev-dependencies, and fails on any edge not listed.
- The graph also enforces three architectural rules that `include_str!` source tests enforce today:
  - the SDK cannot open a data directory, because it does not depend on `prometheus-store`;
  - the verifier cannot sign as an issuer, because it does not depend on `prometheus-kernel`;
  - the core cannot touch the network.

---

## 6. File-by-file migration map

"Wave" refers to section 8.3. Line counts are production lines, excluding tests, at `3a9c2a4` (the original split-planning snapshot). Behavior and tests re-baseline at `2c7d7ff`.

| `src/` file (prod lines) | Goes to | Wave | Notes |
|---|---|---|---|
| `records.rs` (683) | `prometheus-core::records`, `::label` | Phase 0 | Verbatim, except `new_identifier` moves to the kernel and the wall-clock helper moves to the kernel. Add `owner`/`attenuated_by` label validation in Phase 0a (F3). |
| `error.rs` (29) | `prometheus-core::error` | Phase 0 | Same variants and text. `Io` and `Json` behind `std`. |
| `presentation.rs` (300) | core (`Presentation`, `presentation_message`, `require_presentation_fields`), wire (`parse_presentation_json`), crypto (`verify_presentation_signature`) | Phase 0 types; wave 1 functions | The 10 tests split by dependency. |
| `log_tree_head.rs` (203) | core (`SignedTreeHead`, message), wire (`parse_signed_tree_head_json`), crypto (signature check) | Phase 0 types; wave 1 | |
| `log_proof.rs` (246) | `prometheus-core::merkle::v1` | 1 | All 10 tests are pure and move with it. |
| `threshold.rs` (219) | core (counting), crypto (`member` signing) | 1 | Verifier injected (K6). |
| `issuer_crypto.rs` (183) | `prometheus-crypto::ml_dsa` | 1 | Three tests move. |
| `log_chain.rs` (289) | `prometheus-wire::log_v1` (+ crypto `sha256`) | 1 | Phase 0a replaces per-line threshold trust (F1). |
| `kill_bundle.rs` (272), `seal_bundle.rs` (203), `act_bundle.rs` (160) | `prometheus-wire::bundles` | 1 | `ActBundle` uses `DecisionReceipt`, which moved to core in Phase 0. |
| `tokens.rs` (693) | capability (`biscuit_v1`), crypto (`ed25519`), core (`challenge`, `receipt`, `token_facts`, and the record-signature checks in `threshold` with an injected verifier) | 1 | The heaviest split. One owner: W4, plus the wave-1 integration PR. |
| `svid.rs` (578) | `prometheus-wraps::svid_v1` | 2 | All 19 tests build a `Kernel`, so they stay in the shim until wave 3 and then move to `prometheus-kernel`. W5 adds new pure tests inside the crate. |
| `wimse.rs` (809) | `prometheus-wraps::wimse_v1` | 2 | The one test without a `Kernel` (`a_wimse_http_message_signature_that_is_missing_is_refused`) moves; the other 11 stay in the shim until wave 3. |
| `store.rs` (2,430) | `prometheus-store` (+ freeze rules to `core::rules`, note parsers to `wire::log_v1`) | 2 | Three tests move. Phase 2 removes signing from the store. |
| `runtime_check.rs` (1,566) | `prometheus-sdk::runtime_v1` | 2 | Its private `LABORATORY_WELL_KNOWN_CHECK_PATH` and its import of `host::LABORATORY_PUBLIC_CHECK_NAME` switch to `prometheus-wire::names` in Phase 0. Tests that start a host move to `prometheus-net` in wave 3. Rewrite cross-file `include_str!` (section 7.3). |
| `holder_sign.rs` (86) | `prometheus-sdk::holder` | 2 | Rewrite its three source-text tests. |
| `kernel.rs` (4,539) | `prometheus-kernel` (+ Store B checks to `prometheus-verifier`, guard sequence to `core::decision`, walks to `core::delegation`) | 3 | All 278 tests move with it. Shim tests from `svid.rs` and `wimse.rs` move here too. |
| `host.rs` (2,985) | `prometheus-net::host_v1` (+ request and response structs to `wire::http_v1`) | 3 | 163 tests move. The see-walk `include_str!` path becomes workspace-relative. |
| `interface.rs` (1,824), `operator_page.rs` (2,443) | `prometheus-net::console` | 3 | HTML constants, no logic. |
| `main.rs` (2,265) | `prometheus-cli` | 3 | The facade's `src/main.rs` becomes a one-line call. |
| `lib.rs` (34) | stays: the facade | Phase 0 | Its `pub mod` lines and root re-exports never change. |

---

## 7. Non-regression harness

### 7.1 Gates on every PR

| Gate | How it runs | Fails when |
|---|---|---|
| Format | `cargo fmt --all -- --check` | Any formatting difference |
| Tests on 1.85 and on stable | `cargo +1.85.0 test --workspace --locked` and the same on `stable` | Any test fails |
| Test count | `cargo test --workspace -- --list` counted against `tests/BASELINE_TEST_COUNT`. Starts at 604 (`2c7d7ff` / Phase 0a) plus Wave 0 additions; may only rise. | The count drops |
| Golden vectors | `prometheus-testkit` compares freshly computed bytes with committed files (section 7.5) | Any byte differs |
| Artifact corpus | Every historical artifact under `see-walk/` still parses, and its signed bytes still verify against the key embedded in it, ignoring expiry | Any artifact stops verifying |
| Dependency edges | `cargo metadata` compared with the table in section 5 | An edge is not on the allowed list |
| Proofs | Kani job, added in Phase 3, time-boxed; does not gate before Phase 3 | A harness fails |

### 7.2 Where the 604 tests live after the split

| Today | Count | After the split |
|---|---|---|
| `kernel.rs` | 278 | `prometheus-kernel`. Unit tests keep `use super::*`. |
| `host.rs` | 163 | `prometheus-net` |
| `runtime_check.rs` | 58 | Pure tests in `prometheus-sdk`; host-starting tests in `prometheus-net` |
| `svid.rs` | 19 | `prometheus-kernel` (all 19 build a `Kernel`) |
| `wimse.rs` | 12 | 1 in `prometheus-wraps`; 11 in `prometheus-kernel` |
| `tokens.rs` | 11 | `prometheus-capability` (Biscuit), `prometheus-core` (receipt messages) |
| `presentation.rs`, `log_proof.rs` | 10 each | `prometheus-core` |
| `holder_sign.rs` | 8 | `prometheus-sdk` |
| `log_tree_head.rs` | 7 | `prometheus-core`, `prometheus-wire` |
| `issuer_crypto.rs`, `store.rs`, `kill_bundle.rs` | 3 each | `prometheus-crypto`, `prometheus-store`, `prometheus-wire` |
| `act_bundle.rs`, `seal_bundle.rs`, `threshold.rs` | 2 each | `prometheus-wire`, `prometheus-wire`, `prometheus-core` |
| `log_chain.rs`, `records.rs` | 1 each | `prometheus-wire`, `prometheus-core` |

Until a test can reach its final crate, it stays in its facade shim's `#[cfg(test)] mod tests`, where `crate::kernel::Kernel` still resolves. Moving a test never renames it.

### 7.3 Source-text tests

| Test location | Reads | Rewrite |
|---|---|---|
| `runtime_check.rs` (9 tests) | `runtime_check.rs` | None. The self-read still works if the test stays in the same file as the production code. |
| `runtime_check.rs` (4 tests) | `main.rs` | Read `concat!(env!("CARGO_MANIFEST_DIR"), "/../prometheus-cli/src/lib.rs")`, or replace with a behavior test. |
| `holder_sign.rs` (3 tests) | `holder_sign.rs`, `runtime_check.rs`, `main.rs` | The self-read stays. Cross-file reads use workspace-relative paths. "holder-sign must not open a data directory" becomes a dependency-edge check (section 5). |
| `host.rs` (2 tests) | `src/host.rs`, `see-walk/cold-restore-two-host/ANSWERS.md` via `CARGO_MANIFEST_DIR` | Prefix `/../..` because the manifest directory becomes `crates/prometheus-net`. |

### 7.4 Test-only helpers

| Helper | Today | After the split |
|---|---|---|
| `emit_illegal_laboratory_x509_svid`, `emit_illegal_laboratory_wit` | `#[cfg(test)] pub(crate)` | `pub` behind a `test-vectors` feature in `prometheus-wraps`, enabled only by dev-dependencies |
| `Kernel::verifier_challenge_count` | `#[cfg(test)] pub(crate)` | Stays crate-private inside `prometheus-kernel`. Its tests live there. |
| `laboratory_kernel`, `holder_proof`, `fresh_challenge`, `laboratory_agent_type`, `laboratory_capability` (private copies in the `svid.rs` and `wimse.rs` test modules, with similar helpers in `kernel.rs` and `host.rs` tests) | Private copies | One copy in `prometheus-kernel::fixtures` behind `#[cfg(any(test, feature = "test-fixtures"))]`. `prometheus-testkit` enables the feature for crates above the kernel. |

### 7.5 Golden vectors (Phase 0 generates them from `2c7d7ff` behavior)

Committed under `crates/prometheus-testkit/vectors/v1/` and `crates/prometheus-testkit/fixtures/v1-data/`. Regenerating requires `GENERATE_GOLDEN=1 cargo test -p prometheus_identity --test golden_vectors`. The bytes are the `2c7d7ff` v1 concatenations, hashes, well-known documents, and one initialized data directory. Later crates must not change them.

- Each v1 signed concatenation, for fixed inputs: agent type, instance, capability, chain, log line, presentation (with and without envelope key and ancestors), receipt (with and without ancestors), tree head, holder challenge, and verifier challenge.
- `line_hash_content` and `line_hash` for one of each `LogEvent` shape, including historical lines without cascade fields and with `threshold_n` omitted.
- Merkle roots and proofs for 1 through 9 leaves.
- `presentation_document_bytes` for a fixed presentation, together with its SVID URI, WIT `sub`, and `Content-Digest`.
- RFC 3339 seconds formatting at edge instants (epoch, leap day, year 9999), compared with chrono.
- `GET /.well-known/prometheus-check` documents in the loopback and public modes.
- One v1 data directory fixture, created by today's binary, that every later build must open and verify.

---

## 8. Multi-agent execution roadmap

### 8.1 Phase 0a: hot fixes, single agent, before the split

**Complete** as PR #3 at `2c7d7ff` (604 tests). Decision D1 is yes. Wave 0 closes the remaining post-merge audit gaps listed in the Wave 0 PR.

| Fix | Change | New regression tests |
|---|---|---|
| F1 | Verify the log by in-order replay. Require each line's declared threshold to equal the threshold in force. Derive trusted keys only from lines that verified under the earlier key set. Refuse in-directory member secrets when `threshold_n` ≥ 2. | Planted member key with a self-declared n = 1 line is refused. A stolen data directory at n = 2 cannot birth. |
| F2 | Clamp a child's instance and capability expiry to both parent expiries. Refuse a spawn from an expired parent capability. | Child born near the parent's expiry dies with the parent. |
| F3 | Require the safe-label alphabet (`require_safe_label`) for `owner` and `attenuated_by` at write. At verify, refuse the pipe delimiter (`\|`) in those fields (the full alphabet at verify could strand existing records, so check standing data-a first). | Two records cannot share a signed message. |

Exit: 593 existing tests plus the new ones pass, and no existing signed bytes change. Landed at 604 tests.

### 8.2 Phase 0: lock the workspace and the contracts, single agent

Deliverables:

1. `rust-toolchain.toml` (1.85.0 with `rustfmt`), `rust-version = "1.85"`, and the workspace manifest from section 4.1 with today's pins.
2. Twelve crate skeletons with `Cargo.toml` dependency edges from section 5 and crate-level docs.
3. Seed `prometheus-core` with a compiling `no_std` + `alloc` skeleton (`WAVE0_CORE`). Production types stay in the facade until Wave 1. Moving `records.rs` / `error.rs` / message types into core is Wave 1 (W1), not Wave 0, so the root crate remains the compatibility layer.
4. Seed `prometheus-wire::names` with the three protocol constants and point `host.rs` and `runtime_check.rs` at them, which removes the `host.rs` ↔ `runtime_check.rs` cycle.
5. Add the new trait modules (`crypto`, `ports`, `decision`, `replay` signatures), unused for now.
6. Keep each `src/*.rs` file as the facade entry for its module (section 4.11). Files whose items moved in Phase 0 re-export them; every other file stays as it is until its Phase 1 workstream moves it. `src/lib.rs` keeps every `pub mod` line.
7. Golden vectors, the `see-walk` artifact corpus test, `tests/BASELINE_TEST_COUNT`, and the dependency-edge check.
8. CI: `--workspace --locked` on 1.85 and stable, plus the gates in section 7.1.
9. Move `scripts/apply_verify_threshold.py` and its `.rs` snippet files to `scripts/historical/`.

Exit criteria: no behavior change; all tests pass; the golden vectors are committed; section 4 matches the code that exists.

### 8.3 Phase 1: parallel extraction

Every workstream: one branch, one PR, exclusive paths. Wave 2 starts when wave 1 has merged, and wave 3 when wave 2 has merged. Inside a wave, workstreams run at the same time.

| ID | Wave | Owns (exclusive) | Moves | Done when |
|---|---|---|---|---|
| W1 core logic | 1 | `crates/prometheus-core/**`, `src/log_proof.rs`, `src/threshold.rs` | Merkle v1; threshold counting; label rules; pure freeze rules (new functions; the store calls them in W6); delegation and decision functions; note-parser logic as typed `EventKind` (wire calls it in W3) | Core tests pass; facade shims compile; no I/O, clock, or randomness in core |
| W2 crypto | 1 | `crates/prometheus-crypto/**`, `src/issuer_crypto.rs` | ML-DSA functions; Ed25519 holder functions; one `bytes_32_from_hexadecimal`; SHA-256 digest; member signing; trait implementations | Known-answer tests pass; the crate exposes the single hex helper that replaces the copies in `tokens.rs`, `svid.rs`, and `wimse.rs` |
| W3 wire | 1 | `crates/prometheus-wire/**`, `src/log_chain.rs`, `src/kill_bundle.rs`, `src/seal_bundle.rs`, `src/act_bundle.rs`, `src/presentation.rs`, `src/log_tree_head.rs` | v1 log JSON form; bundle formats; presentation and tree-head JSON parsing; `presentation_document_bytes`. The two signature-check functions stay as shim bodies calling `crate::tokens::verify_decision_receipt_signature` until the wave-1 integration PR. | Golden vectors byte-identical |
| W4 capability | 1 | `crates/prometheus-capability/**`, `src/tokens.rs` | Biscuit v1. Holder Ed25519 functions and record-signature checks stay as shim bodies until the wave-1 integration PR. | All 11 `tokens.rs` tests pass where they now live |
| W5 wraps | 2 | `crates/prometheus-wraps/**`, `src/svid.rs`, `src/wimse.rs` | SVID v1 and WIMSE v1; `test-vectors` feature; new pure tests on fixed keys | New pure wrap tests pass in the crate; all 19 `svid.rs` and 11 `wimse.rs` `Kernel` tests still pass in the shims |
| W6 store | 2 | `crates/prometheus-store/**`, `src/store.rs` | `Store`; it now calls `core::rules`; secret files; backup and restore; writer lock | Standing data-a fixture opens; all tests pass |
| W7 SDK client | 2 | `crates/prometheus-sdk/**`, `src/runtime_check.rs`, `src/holder_sign.rs` | Runtime and holder signing, with no kernel, store, or net dependency | Pure tests in the SDK; host-starting tests stay in the shim |
| W8 kernel | 3 | `crates/prometheus-kernel/**`, `crates/prometheus-verifier/**`, `src/kernel.rs` | `Kernel`; Store B checks into the verifier as functions over `VerifierView`; shim-held `svid.rs` and `wimse.rs` kernel tests | 278 kernel tests plus moved shim tests pass |
| W9 net | 3, after W8 | `crates/prometheus-net/**`, `src/host.rs`, `src/interface.rs`, `src/operator_page.rs` | Host routes, HTML assets, HTTP bodies into `wire::http_v1` (W9 owns that module from wave 3) | 163 host tests plus moved runtime tests pass |
| W10 CLI | 3, after W9 | `crates/prometheus-cli/**`, `src/main.rs` | Command tree; facade `main.rs` delegates | Every `scripts/demo*.sh` runs unchanged |

Two rules keep functions in transit from causing conflicts:

1. **Shims may call facade paths.** A shim may call another module's facade path (for example `crate::issuer_crypto::sign_with_module_lattice_secret`). Facade paths are frozen from Phase 0, so code keeps compiling no matter which owner merges first.
2. **Each wave ends with one integration PR.** A single agent, usually the Phase 0 agent, replaces the temporary shim bodies with re-exports from their final crates. For example, after wave 1 it points `tokens.rs`'s holder functions at `prometheus_crypto::ed25519`. The integration PR deletes duplicate copies and changes no behavior. The next wave starts after it merges.

### 8.4 Phase 2: the network plane and post-quantum tiers, in parallel

Each workstream starts with a contract-change PR that adds its proposed items and new dependencies (section 9). Dependencies between workstreams are listed. Without a dependency, workstreams run at the same time.

| ID | Workstream | Main crates | Depends on | Delivers (plan section) |
|---|---|---|---|---|
| N1 | Transport | net, sdk, crypto | — | `rustls` 0.23.49+ with `aws-lc-rs` 1.20.0+; TLS server; mutual TLS; X25519MLKEM768 asserted in tests; exporter API; bounded worker pool; `ring` removed (6.4, 7.7) |
| N2 | Agent-held keys | kernel, sdk, wire v2, store | — | `EnrollRequest` with proof of possession; no `holders/` in agent-held mode; lab mode behind a feature (6.3) |
| N3 | Revocation feed | kernel, verifier, wire v2, net | N1 for transport (may stub) | Checkpoints, Merkle v2 consistency proofs, `GET /prometheus/feed`, MAC'd verifier state log, staleness refusal, kill-request endpoint (6.5) |
| N4 | Tier 2 hot path | core, crypto (`mac`), verifier, sdk, kernel | N1, N2 | Leases, exporter-derived session keys, RFC 9421 `hmac-sha256`, replay counters, checkpoint signing of hot log lines (7.3 lever 2) |
| N5 | Tier 0 root | crypto (`slh-dsa`), wire v2, verifier, cli | — | Trust bundle manifest; offline signing command; dual-implementation verification; mixed-algorithm threshold policy (7.3 lever 3) |
| N6 | Wraps v2 and key roles | wraps, kernel, capability, crypto (`aws-lc`) | N1 | ML-DSA-65 CA and holder-key leaves (`rcgen` 0.14.12); ML-DSA-65 WIT with thumbprint `cnf`; agent-signed requests; key-role split on the issuer record; `biscuit-auth` 7.0.0 with a rotating root (7.5, 7.6) |
| N7 | SDK and SanctumAI dogfood | sdk, verifier, net | N2, N3, N4 | `AgentIdentity`, `Session`, `VaultGuard`; a Prometheus-side reference vault (`prometheus-net` example) that fronts a fake upstream; an integration contract note for Sanctum; a dogfood walk on Jason's hosts (6.6) |
| N8 | Adversarial harness | testkit, top-level `tests/` | grows with each of the above | Scenarios S1 to S15 from plan section 10, as multi-process tests |

Suggested order when agents are limited: N1, N2, and N5 first, since they have no dependencies. Then N3 and N6. Then N4. Then N7. N8 runs throughout.

Caveats from the brief that bind specific workstreams (plan 7.9):

| Workstream | Caveat | Required action |
|---|---|---|
| N1 | The TLS exporter was not re-verified in `rustls` 0.23.49. It exists in the pinned 0.23.23. | Add a test that derives exporter keying material on both ends after the upgrade. |
| N1, N6 | Minimum supported Rust version of the new crate versions is unchecked against 1.85. | Check before bumping; raise `rust-version` only by contract change. |
| N4 | Per-request MAC cost is not benchmarked. Macaroon and BLAKE3 crates have no known audit. | Benchmark on target hardware. Prefer `hmac` and `hkdf`, or the `aws-lc-rs` equivalents, until an audit exists. |
| N5 | No independent audit is known for `fips205` or `slh-dsa`, and `aws-lc-rs` has no SLH-DSA with no announced date. | Verify every manifest with both pure-Rust implementations and known-answer vectors before publishing it. |
| N6 | Native RFC 10073 composite support in `rustls-webpki` and `x509-cert` is unverified. | Stay on pure ML-DSA-65 certificates (RFC 9881); do not take a composite dependency. |
| N6 | Whether `draft-ietf-wimse-workload-creds-03` accepts a thumbprint-only `cnf` is unconfirmed. | Confirm before naming the v2 token "WIMSE". |
| Any | HSM support for stateful hash-based signing was not checked. | Do not plan LMS, HSS, or XMSS signing without an HSM that owns the state. |

### 8.5 Phase 3: proofs, dedicated agent

| Step | Work |
|---|---|
| P1 | Add Kani to CI as a separate, time-boxed job. Write harnesses K1 to K11 (plan 9.2) against `prometheus-core`. Start with K3, K5, and K7, the three that guard F1 to F3. |
| P2 | Refactor any core function that Kani cannot handle into a primitive form with `Timestamp` and `&str` inputs, without changing behavior. The golden vectors guard this. |
| P3 | Write `prometheus-core-spec`, the Verus model, for V1 to V4 (plan 9.3), plus bounded Kani checks that the model and the core agree. |
| P4 | Write a proof-coverage table in the crate docs mapping each `SOURCE-OF-TRUTH.md` invariant to the harness or proof that covers it, or to "test only". |

---

## 9. Merge and conflict protocol

1. **Branches:** one per workstream, named `ws/<phase>-<id>-<slug>` (for example `ws/p1-w3-wire`).
2. **Ownership:** the "Owns" column in section 8 is binding. If a change needs a path you do not own, open a contract-change PR or hand the edit to the owner.
3. **Contract-change PR:**
   - One agent, small scope.
   - Updates this document's section 4 and the code skeleton together.
   - Merges before dependents rebase.
   - Records the change in a short "Contract changes" list appended to this file.
4. **`Cargo.lock` conflicts:** take `main`'s lockfile, run `cargo check --workspace`, then `cargo test --workspace --locked`. `cargo check` adds missing workspace-member entries without upgrading locked registry versions. Never run `cargo update` in a workstream PR.
5. **Rebase cadence:** rebase onto `main` before opening the PR and after each merge in the same wave.
6. **Merge order inside a wave:** any order, because ownership is exclusive. Across waves: all of wave N before wave N+1 starts merging.
7. **Behavior changes:** never in Phase 1. In Phase 0a and Phase 2, only with new tests that name the changed rule.

---

## 10. Open questions

| Question | Owner | Blocks |
|---|---|---|
| Does Jason approve Phase 0a (F1 to F3) before the split? | **Yes.** Merged as PR #3 at `2c7d7ff` (604 tests). | — |
| Can `prometheus-core` be `no_std` with `chrono` and `serde_json` limited to their `alloc` features, or does it keep `std` until Phase 3? | Wave 0 records: the crate is `no_std` + `alloc` as an empty skeleton. `chrono` / `serde_json` stay in the facade until Wave 1 moves types. | Wave 1 W1 |
| Do the new crate versions in plan 7.8 build on rustc 1.85, the stated minimum supported version? | N1 and N6 agents | N1, N6 |
| What are `aws-lc-rs` build prerequisites for the `fips` feature in CI? | N1 agent | N1 |
| Does `draft-ietf-wimse-workload-creds-03` accept a thumbprint-only `cnf`? | N6 agent | Naming the v2 WIT "WIMSE" or a Prometheus profile |
| What are SanctumAI's proxy-vault integration points? (Not in this repository.) | Jason / Sanctum | N7 vault adapter |
| Does kill get a 1-of-n threshold (plan decision D6)? | Jason | N3 automated kill |

---

## Contract changes

- **Wave 0 (this PR):** workspace skeletons, `rust-toolchain.toml` 1.85.0, CI on 1.85.0 and stable, golden vectors from `2c7d7ff`, `prometheus-core` `no_std`+`alloc` skeleton (types stay in the facade). v1 declared-threshold is `>=` then adopt declared n; Phase 2 equality is a v2 encoding. Write-side `owner` / `attenuated_by` use the safe-label alphabet `[A-Za-z0-9_./-]`; verify still refuses only `|`. Issuing stores fail closed without `issuer.secret`; check-only stores may omit it and pin via the accept list. Unsigned log lines cannot raise `threshold_n` / `verify_threshold_n` floors. Decision-receipt sign and verify refuse `|` in pipe-joined fields (including `reason`).
