# Prometheus architecture plan

Networked identity plane, post-quantum posture, and a verified core.

- **Status:** proposal for Jason Gale's review. This is not a lock and it does not reverse anything in `SOURCE-OF-TRUTH.md`. Where the plan needs a lock changed, section 8 names the lock and proposes wording.
- **Code baseline:** `main` at `2c7d7ff` (PR #3, Phase 0a F1–F3). All 604 tests pass with `cargo +1.85.0 test`. Prior documentation baseline was `3a9c2a4` / 593 tests (PR #1).
- **Companion:** [`WORKSPACE-CONTRACTS.md`](WORKSPACE-CONTRACTS.md) holds the crate split, the frozen interfaces, and the multi-agent roadmap.
- **Inputs:** this repository, and Research's brief `PROMETHEUS-PQ-BRIEF-2026-12-18.md` (cited as "the brief"). Facts the brief verified are attributed to it. Items the brief marked unverified stay marked unverified (section 7.9).

Conventions:

- Code references name the file and the function or type as of `2c7d7ff` unless a finding is explicitly dated to `3a9c2a4`. Line numbers appear only where they help.
- Names this plan introduces (crates, traits, endpoints, fields) are marked *proposed* and defined in `WORKSPACE-CONTRACTS.md`.
- Product names follow `NAMING.md`: Create Agent Principal is `birth_write`, Assertion Act is `present_capability`, Decommission is `kill_instance` or `kill_capability`, and Check is `check_tool_action`.

Roles used throughout:

- **Issuer:** the one store per trust domain that can mint. Today a `Kernel` that holds `issuer.secret`.
- **Verifier:** a check-only store that pins an issuer key and never mints. Today "Store B" and the public check host `check.prestigeworldwide.digital`.
- **Proxy vault:** a verifier that also holds upstream credentials (cloud, MDM) and makes the upstream call itself. This is the SanctumAI dogfood role.
- **Agent runtime:** the process that acts for one instance and holds that instance's holder key.

---

## 1. Summary

Prometheus already has the hard part of an identity system that contains agentic lateral movement. Identity starts as an authorized act. Every act is scoped (intent, audience, act authority) and holder-bound. Authority only shrinks along delegation. Death travels to verifiers that never copy the issuer's records. The lab has also run a real three-host topology: issuer on the operator machine, an agent on a separate host, "Hermes", and a public check-only verifier (`see-walk/hermes-agent-before-tool`).

What it lacks is a network plane that can carry real agent traffic:

- The issuer generates and stores every agent's holder secret.
- The only network link uses classical key exchange.
- The wraps are signed by an issuer key rather than the agent's key.
- Every Check rescans the whole log and performs several heavy post-quantum signatures.
- Kill reaches verifiers only when an operator carries a bundle.

The target:

- One issuer per trust domain that never sees agent keys.
- Verifiers, including SanctumAI proxy vaults, that learn about kills from a signed feed within seconds and refuse when that feed goes stale.
- Agents that never hold upstream cloud or MDM secrets.
- Heavy post-quantum signatures only on rare control-plane events and once per session, with per-request checks on 256-bit symmetric MACs.
- A hash-only root of trust that survives a lattice break.
- A `prometheus-core` crate whose fail-closed rules are machine-checked.

Section 2.3 reports three invariant violations on `main`, each reproduced with a throwaway test. All three are pure-logic properties that a bounded model checker finds directly, which is why the verified core is part of this plan and not an afterthought. Section 11 lists the decisions Jason needs to make.

---

## 2. Current state

### 2.1 What already works

| Property | Where it lives | Notes |
|---|---|---|
| Five closed, issuer-signed records | `records.rs` (`AgentType`, `Instance`, `Capability`, `Chain`, `Issuer`); `*_issuer_signature_message`; `store.rs` `sign_*_record` | ML-DSA-65 over documented concatenations. A planted file without a trusted signature cannot act (`tokens.rs` `require_trusted_*_issuer_signature`). |
| No-raise ("freeze") rules at every persist | `store.rs` `save_agent_type`, `save_instance`, `save_capability`, `save_chain`, `save_issuer` | Limits, intents, depth, lifetime, expiry, holder key, parent, revoke flags, and seal dates can only shrink. |
| Attenuation and delegation | `kernel.rs` `attenuate_capability`, `spawn_child`, `require_child_act_authority_compatible`; `records.rs` `is_narrower_or_equal` | The child-path rule closes the Biscuit `starts_with` sibling-prefix hole (`kernel.rs` `require_request_within_capability`). Token facts must agree with the record (`tokens.rs` `require_token_facts_agree_with_record`). |
| Holder-bound acts with one-time challenges | `kernel.rs` `issue_holder_challenge`, `require_holder_proof`, `require_unused_challenge`, `issue_verifier_challenge` | 60-second window (`CHALLENGE_WINDOW_SECONDS`). A verifier proves possession without holding the secret (`require_holder_proof_from_present`). |
| Signed hash-chained log, Merkle proofs, signed tree heads | `log_chain.rs`, `log_proof.rs`, `log_tree_head.rs` | SHA-256 chain and tree. Each line also carries an issuer signature. |
| Portable Decommission and seal | `kill_bundle.rs`, `seal_bundle.rs`, `act_bundle.rs`; `kernel.rs` `accept_kill_bundle_artifacts`, `accept_seal_bundle_artifacts` | Kill content is bound through a recomputed line hash (`act_bundle.rs` `line_hash_from_bound_issuance_log_line`), a Merkle inclusion proof, and a signed tree head. Cascades are signed inside the kill line. |
| Short-lived artifacts | `presentation.rs` `LABORATORY_PRESENTATION_WINDOW_SECONDS` (60 s); `svid.rs` `LABORATORY_SVID_LIFETIME_SECONDS` and `wimse.rs` `LABORATORY_WIT_LIFETIME_SECONDS` (300 s caps) | Wraps never outlive the Assertion Act. "Short life is not kill" is enforced by still running present-verify inside every wrap verify. |
| Lattice identity root with k-of-n issuance | `issuer_crypto.rs`, `threshold.rs` | Standing store is n = 2 with member two outside the data directory. The lab also ran n = 3. |
| Issuing, check-only, and public check-only roles | `host.rs` `HostMode`, `check_only_path_allowed`, `laboratory_well_known_check_document` | The runtime learns check paths from `GET /.well-known/prometheus-check` (`runtime_check.rs`). |
| Restore of the same issuer | `store.rs` `export_issuer_backup`, `restore_issuer_backup`; `kernel.rs` `restore_diagnostics` | Implements "one kernel, restorable". |
| Test and CI baseline | 604 tests at `2c7d7ff` (PR #3). Live count is `tests/BASELINE_TEST_COUNT` and may only rise. | `.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo check --workspace --locked`, and `cargo test --workspace --locked` on Rust `1.85.0` and `stable`. `rust-toolchain.toml` pins `1.85.0`. |

### 2.2 The code is already event-sourced

Rungs 107 through 132 each closed the same class of hole: an unsigned JSON file disagreed with a signed log line, and the file won. The fixes made the signed line win:

- `store.rs` `load_issuer` overlays signed seal dates, previous-key dates, member keys, and thresholds from the log.
- `load_instance` sets an instance to revoked when a signed `kill_instance` line names it.
- `kernel.rs` `load_trusted_chain` forces `revoke_from_here` from signed kill lines.
- `kill_instance` writes the whole cascade into one signed line before it touches any file.

In practice the issuance log is the source of truth and the five record directories are caches of it. The target architecture makes that explicit (section 9 and `WORKSPACE-CONTRACTS.md` section 4.4):

- A pure function replays verified log lines into issuer state.
- Records are projections of that state.
- Every rule is checked against the replayed state, never against an unsigned file.

### 2.3 Three findings on `main`

Each was reproduced against `3a9c2a4` with a throwaway test in a scratch copy outside this repository. Decision **D1** and **Phase 0a** landed in PR #3 at `2c7d7ff` (604 tests). Wave 0 closes the remaining post-merge audit gaps (unsigned threshold-floor DoS, missing `issuer.secret` replay fallback, decision-receipt delimiter, write-side safe-label). Step-by-step reproduction details of the original findings went to Jason directly rather than into a public document.

**F1. The trusted key set and the threshold are read from the log being verified.**

Where it happens:

- `log_chain.rs` `verify_issuance_log_text_with_threshold` ignores its threshold argument (`_threshold_n`, line 202). It verifies each line at the line's own `threshold_n` field (line 244).
- `store.rs` `load_issuer` (line 1070) builds the trusted member set from `signed_issuer_member_public_keys` and previous keys from rotate notes. Both come from `read_log` (line 1968), which parses lines without checking any signature.
- `list_additional_member_secrets` still loads member secrets stored inside the data directory.

Measured impact: an attacker who holds the issuing data directory, including `issuer.secret`, but not the outside member-two secret can reach `threshold_n = 2`. In the scratch test, `verify_log_chain` passed, `member_count` became 3, and `birth_write` and `check_tool_action` succeeded without member two. That defeats the property Rungs 105, 106, 107, and 124 established: "Member two must live outside the data directory."

Fix direction:

- Replay the log in order from a pinned starting state.
- A line that changes the key set or the threshold must verify under the key set and threshold in force before it.
- A line's declared threshold must equal the replayed threshold, and the threshold can never decrease.
- Refuse in-directory member secrets once n is 2 or more.

**F2. A spawned child can outlive its parent.**

Where it happens:

- `kernel.rs` `spawn_child` calls `create_live_instance`, which sets `expires = born + lifetime_seconds`.
- `issue_capability_record` clamps the child capability to the child instance only.
- `require_child_capability_expiry_not_after_parent` is called only from `attenuate_capability`.
- `spawn_child` never checks the parent capability's expiry.

Measured impact: a child spawned 10 seconds before its parent's one-hour expiry lived 3,590 seconds past the parent. With `max_delegation_depth` d, a compromised agent can extend its presence by about d lifetimes. That breaks the short-lifetime backstop the post-quantum design relies on (section 7.3).

Fix direction:

- Child instance and capability expiry must be at most `min(parent instance expiry, parent capability expiry)`.
- Refuse a spawn from an expired parent capability.

**F3. Record signatures do not authenticate exactly one record.**

Where it happens:

- `records.rs` `instance_issuer_signature_message` and `agent_type_issuer_signature_message` join fields with `|`.
- The `owner` field never passes through `kernel.rs` `require_safe_label`, and `host.rs` `owner_from_birth_request` accepts it from the request body.
- PR #1 added delimiter refusal for presentations only (`presentation.rs` `require_delimiter_safe_field`).

Measured impact: two instance records with different `expires` (2026 versus 2099) and different `holder_public_key` produced byte-identical signed messages. One issuer signature over a crafted-`owner` record therefore also authenticates a planted record with a far-future expiry and a different holder key. That is a first-binder bypass for anyone who can choose `owner` at birth or spawn and can write the data directory.

Fix direction:

- Now: require the safe-label alphabet for `owner` and `attenuated_by` at write. At verify, refuse only the `|` delimiter in those fields, the same way PR #1 treats presentations. Refusing the whole safe alphabet at verify could strand existing records whose owner contains, for example, a space, so check the standing store first. No signed bytes change.
- Later: a v2 encoding that is length-prefixed and domain-separated (section 7.5).

### 2.4 What blocks networked multi-agent use

| # | Blocker | Code fact | Why it matters for lateral movement | Fixed in |
|---|---|---|---|---|
| B1 | The issuer creates and keeps every holder secret | `kernel.rs` `create_live_instance` generates the holder key and calls `store.rs` `save_holder_secret` (`holders/<id>.secret`). `POST /sign-holder-nonce` signs on the issuing host. The Hermes walk copied `holder.secret` by hand (`see-walk/hermes-agent-before-tool/hermes-copy-note.txt`). Backups include `holders/`. | One issuer compromise yields every agent's key. Keys travel over copy channels. | 6.3 |
| B2 | No network server: loopback-only, sequential, hand-written HTTP/1.1, no TLS server | `host.rs` `require_loopback`. `run_host_with_mode` serves `for stream in listener.incoming()` one connection at a time. PR #1 added 1 MiB and 5-second read caps. | One slow client stalls a verifier. Public exposure depends on an external proxy. No mutual TLS. | 6.4 |
| B3 | The one network link uses classical key exchange | `runtime_check.rs` `public_https_client_config` builds on `rustls::crypto::ring::default_provider()` with `rustls =0.23.23`. ring has no ML-KEM (the brief, 3.1). | Traffic to the public check host can be recorded now and decrypted later. | 7.7 |
| B4 | Wraps are signed by an issuer key, not the agent's key | `svid.rs` `emit_certificate_pem` self-signs with the Biscuit envelope key, so every SVID has the same subject key. `wimse.rs` `sign_workload_identity_token` puts that same key in `cnf.jwk`. `sign_laboratory_wimse_http_message` is computed by the issuing host at present time over fixed components (`@method`, `@request-target`, `content-digest`), with no `@authority`, `created`, or nonce. | The wraps cannot serve as a mutual-TLS client credential or as WIMSE workload proof of possession. The token, HTTP signature, and present replay cleanly to any verifier inside the window. Only the separate verifier-nonce holder signature stops that replay, so holder binding rests entirely on one extra round trip. | 7.6 |
| B5 | One classical key plays four roles and can never rotate | `biscuit_public_key_hex` is the Biscuit root, the SVID signer, the WIT signer, and the HTTP-signature signer. `store.rs` `require_biscuit_public_key_not_swapped` refuses any change for the issuer's life. | This is the longest-lived classical key in the system. It blocks the brief's "aggressive authority key rotation" advice. | 7.5 |
| B6 | Every act is O(log size) and performs heavy signatures | `evaluate_capability`, `require_present_in_issuance_log`, and `require_unused_challenge` scan `read_log`. Each Check appends challenge, challenge-spent, and check lines and signs a receipt: at least 4 × `threshold_n` ML-DSA signatures (8 at the standing n = 2). `load_issuer` makes about eight full log passes per call. | Throughput falls as the log grows. Heavy post-quantum operations sit on the per-request path. | 7.3, 7.4 |
| B7 | Verifier state is per-process or unsigned | Verifier challenges live in a `HashMap` capped at `MAX_VERIFIER_CHALLENGES` = 4096 and fail closed when full. Accepted kills are plain lists in `issuer.json` with no signed line (STATUS lists "kill-accept second log line" as parked). | Verifiers cannot scale out. An unauthenticated caller can fill the challenge table and lock everyone out. A local file edit can drop an accepted kill. | 6.5 |
| B8 | Kill distribution is manual and time-unbounded | The operator carries kill and seal bundles. "The kernel does not push." Verifiers have no staleness limit. | Kill latency is human latency. A partitioned verifier keeps allowing until artifacts expire. | 6.5 |
| B9 | No versioned wire or signature format | Canonical messages evolve by appending optional suffixes (`presentation_message`, `decision_receipt_message`). The log line hash depends on `LogEvent` field order and `skip_serializing_if` attributes (`log_chain.rs` `line_hash_content`). The algorithm is inferred from key length (`issuer_crypto.rs` `fixed_bytes`). | Post-quantum upgrades and new artifacts cannot be added without risking historical verification. | 7.5 |
| B10 | One crate, with monolithic modules | `kernel.rs` has 4,539 production lines, `host.rs` 2,985, and `store.rs` 2,430, mixing persistence, policy, and signing. There is no `rust-toolchain.toml`. A fresh rustc 1.83 cannot even parse the locked `clap 4.6.6` manifest (it needs edition 2024 support), while CI uses unpinned stable. | Parallel work collides. The rules are hard to isolate for proof. | `WORKSPACE-CONTRACTS.md` |

---

## 3. Threat model

### 3.1 The attack being contained

An agent is compromised through prompt injection, malicious tool output, or code execution in a dependency. The attacker then:

1. **Sweeps the environment for credentials:** environment variables, dotfiles, cloud metadata endpoints, token caches, `~/.aws`, kubeconfig, and MDM API tokens.
2. **Pivots upward:** into the cloud control plane (identity policies, storage, key management), the MDM (device commands, profile pushes), or CI/CD.
3. **Pivots sideways:** into other agents' identities, either by spawning wider children or by stealing other agents' holder keys.

Prometheus cannot stop the agent from misusing the authority it legitimately holds. It can make that authority small, short-lived, holder-bound, and quickly revocable. It can also make sure nothing worth stealing sits next to the agent.

### 3.2 Adversary capabilities

| ID | Capability | Example |
|---|---|---|
| A1 | Runs code as the agent process | Prompt-injected agent calls tools with attacker arguments. Reads the agent's files and memory. |
| A2 | Root on the agent host | Reads every secret on the host. Observes loopback traffic. |
| A3 | Network position | Records traffic for later decryption. Drops or delays kill feeds. Partitions a verifier. |
| A4 | Holds a stolen artifact | Present, WIT, SVID, receipt, or bundle copied from logs, proxies, or traffic. |
| A5 | Reads or writes the issuing data directory | The "planted file" class that Rungs 107 through 132 defend. F1 and F3 live here. |
| A6 | Compromises one verifier or proxy vault | Ignores kills locally. Uses the vault's upstream credentials. |
| A7 | Future cryptanalysis | A quantum computer large enough to break Ed25519 and X25519, or a classical break of the module-lattice assumptions behind ML-DSA and ML-KEM. |

### 3.3 Security goals and the mechanism for each

| Goal | Mechanism | Section |
|---|---|---|
| G1. Agents hold no standing upstream secrets | Proxy-vault custody; upstream credentials are minted per request scope | 6.6 |
| G2. Every act is holder-bound, scoped, and short-lived | Holder key bound once at birth; capability scope; 60 to 300 second leases bound to the TLS session | 6.3, 7.3 |
| G3. Authority only shrinks along delegation, including time | Spawn and attenuate rules, with F2 fixed and proven | 9 |
| G4. Decommission reaches every verifier within seconds and always wins | Signed checkpoint feed; verifiers refuse when the feed is stale | 6.5 |
| G5. Unknown is refused | Existing rule ("Partition death is already refused") plus staleness | 6.5 |
| G6. A signature authenticates exactly one meaning, and planted files cannot act | Replayed trust set (F1); unambiguous encodings (F3) | 7.5, 9 |
| G7. A lattice break cannot forge the root, and a classical break cannot forge anything long-lived | Hash-only Tier 0 root; Tier 2 is symmetric; Tier 1 is hybrid and rotatable | 7.4 |
| G8. Issuer compromise does not expose agent keys | Agent-generated holder keys | 6.3 |

### 3.4 Out of scope

- Replacing the human identity provider (locked: "Do not plan the human identity provider replacement in this tree").
- A secrets-management product inside Prometheus. The vault holds secrets. Prometheus decides whether an act may use them.
- Stopping a fully compromised issuer from minting. The mitigations are outside members at n ≥ 2, seal, and Tier 0 revocation of the issuer key set.

---

## 4. Flow A: a child agent calls a SanctumAI proxy vault

Scenario: parent agent P has agent type `ops-reader`, `allowed_intents = [read, read/limited]`, and `authorization_limit = aws/prod`. P spawns child C to read one storage prefix. C calls a proxy vault over the network, and the vault calls the cloud with its own credentials.

| Step | What happens | Crypto tier (7.4) | Today in code | Target change |
|---|---|---|---|---|
| A1. Key | C's runtime generates its holder key locally. The secret never leaves C's host. | none | The issuer generates it (`create_live_instance`) | Agent-generated key; the request carries the public key plus a proof of possession (6.3) |
| A2. Spawn | P proves possession on a fresh challenge. The issuer checks: P and P's capability are live and present in the log; C's scope ⊑ P's scope (`is_narrower_or_equal`); act authority is compatible; `hop_index` ≤ depth; C expires no later than P (F2). It writes one signed `spawn` line. | Tier 1 (rare) | `spawn_child` | F2 clamp; holder key comes from the request |
| A3. Assertion Act | The issuer signs a 60-second presentation naming C's holder key, the ancestors (P), the scope, and the act authority. | Tier 1 | `present_capability` | Unchanged bytes (v1); v2 adds an encoding version (7.5) |
| A4. Session | C opens mutual TLS to the vault: X25519MLKEM768 key exchange, client certificate on C's holder key. C signs the TLS exporter value plus the presentation hash. The vault verifies the presentation (accept list, seal, kills, expiry), checks feed freshness, and grants a lease of at most 300 seconds. Both sides derive a session MAC key from the exporter. | Tier 1, once per session | `verify_presentation` plus `require_holder_proof_from_present` (verifier nonce) | The exporter replaces the nonce round trip and the 4096-slot table (6.4) |
| A5. Tool call | C sends `GET` for one object with an RFC 9421 `hmac-sha256` signature (session key) covering method, authority, path, content digest, lease ID, and a counter. The vault checks the 32-byte MAC, the counter, lease expiry, scope (audience `aws/prod/s3/bucket-x`, intent `read`), and the current kill epoch. It then calls the cloud with a short-lived credential whose policy derives from the capability. | Tier 2: no asymmetric crypto | none; today each Check is a separate present-plus-nonce exchange | Leases and request MACs (7.3) |
| A6. Audit | The vault appends a hash-chained, MAC'd decision line and periodically signs a checkpoint over its own log. | Tier 2 per request; Tier 1 per checkpoint | Receipts are ML-DSA-signed per Check (`record_decision_receipt`) | Checkpoint signing (7.3) |
| A7. Optional narrowing | C narrows its lease for a sub-tool by adding a caveat. The vault verifies the keyed-hash chain with its root secret. | Tier 2 | none | Macaroon-style caveats (7.3) |

**What a compromised C (A1, A2) gets:**

- C's holder key and a lease of at most 300 seconds, scoped to read on one bucket.
- No cloud keys: they live in the vault.
- It cannot spawn wider (scope rules), outlive P (F2 fixed), or reuse the lease at another vault (bound to audience and TLS session).
- It cannot replay requests (counter).

**What a stolen artifact (A4) gets:** a presentation or WIT without C's holder key opens no session. A recorded session is useless after the key exchange because the session key never leaves the two endpoints.

---

## 5. Flow B: compromise detected, kill, and every verifier fails closed

Scenario: the vault sees C list objects outside its normal pattern, or the operator decides to Decommission P's whole tree.

| Step | What happens | Today in code | Target change |
|---|---|---|---|
| B1. Contain locally | The vault denies C immediately (local quarantine, no crypto) and sends a kill request to the issuer over its mutual-TLS identity. Kill can only reduce authority, so the worst a malicious verifier can do with this path is deny service. | none | Kill-request endpoint with per-verifier rate limits (6.5) |
| B2. Decommission | The issuer writes the cascade line: the instance plus `killed_instance_ids` and `killed_capability_ids`. That line is the commit point. | `kill_instance` (operator `POST /kill` with confirm equal to the instance ID) | Unchanged semantics; see decision D6 on kill thresholds |
| B3. Publish | The issuer signs a new checkpoint at once: tree head, tree size, and the previous checkpoint's hash. Emergency whole-issuer kills can be dual-signed with SLH-DSA (the brief, 1.2c). | `export_kill_bundle` builds one bundle per kill, on demand | Proposed feed endpoint `GET /prometheus/feed?after=<tree_size>` (6.5) |
| B4. Distribute | Verifiers poll the feed every 2 to 5 seconds over post-quantum mutual TLS. An optional push ping carries no content and is only a hint. Mirrors and relays need no trust because every page is verified. | The operator carries files | Pull feed. "The kernel does not push" stays literally true. |
| B5. Apply | The verifier checks the checkpoint signature against keys pinned by the Tier 0 trust bundle, checks that the new tree extends the old one, and checks inclusion of each kill line. It records the kill in its own tamper-evident log, then ends every session whose instance, capability, or ancestor is killed. | `accept_kill_bundle_artifacts`, `refuse_if_accepted_kill_for_presentation`, `refuse_if_local_death_for_presentation` | Session table indexed by instance and ancestors; signed or MAC'd verifier state (closes B7) |
| B6. Fail closed when stale | If the verifier has no fresh checkpoint for longer than `S_max` (for example 30 seconds at a vault), it refuses every act for that issuer. The issuer emits heartbeat checkpoints every `H < S_max / 3` even when nothing changes. | none | Staleness policy per trust domain (6.5) |
| B7. In flight | The next request on a killed session fails its lookup. Leases end within 300 seconds regardless. | n/a | Session termination hook |

Kill latency becomes roughly the poll interval plus one round trip plus verification: seconds, not human time. A partitioned verifier stops allowing after `S_max`.

**Attacks on the kill path:**

| Attack | Result |
|---|---|
| Suppress the feed (A3) | Verifiers refuse at `S_max`. Availability suffers, safety holds. |
| Replay an old checkpoint | Refused: tree size must grow and the extension proof must hold. |
| Forge a checkpoint | Requires the k-of-n Tier 1 keys. |
| Compromise one verifier (A6) | That verifier can ignore kills, but only for its own resources. Bound the damage with short upstream credentials that the cloud itself expires. |

---

## 6. Networked identity plane

### 6.1 Trust boundaries

```text
 TB0  offline                     TB1  issuer host (one per trust domain)
+-----------------------+        +--------------------------------------------+
| Tier 0 root custodians|  signs | Issuer kernel (Create Agent Principal)      |
| SLH-DSA key, k-of-n   +------->| issuer.secret, member keys (outside custody)|
| trust bundle manifest |  rare  | operator console: 127.0.0.1 only            |
+-----------------------+        | feed publisher: read-only, mutual TLS       |
                                 +-------------+------------------------------+
                                               | checkpoints, kill/seal lines
                                               v (pull, PQ-hybrid TLS)
 TB2  untrusted network          +--------------------------------------------+
                                 | relays and mirrors (optional, hold nothing) |
                                 +-------------+------------------------------+
                                               |
            +----------------------------------+-------------------------+
            v                                                            v
 TB3  verifier hosts                                  TB4  proxy-vault hosts (SanctumAI)
+-----------------------------+                     +------------------------------------+
| public check host           |                     | prometheus-sdk VaultGuard          |
| pinned trust bundle         |                     | pinned trust bundle, sessions      |
| accepted kills, sessions    |                     | upstream credentials (cloud, MDM)  |
+-----------------------------+                     +------------------+-----------------+
            ^                                           ^              | short-lived
            | Assertion Act + holder proof              | session MACs | scoped creds
            |                                           |              v
 TB5  agent host                                        |    TB6  upstream control planes
+-----------------------------+                         |   +-------------------------+
| agent runtime + SDK         +-------------------------+   | cloud APIs, MDM APIs    |
| holder key (never exported) |                             +-------------------------+
| no upstream secrets         |
+-----------------------------+
```

### 6.2 What each role holds

| Role | Holds | Must never hold | Interfaces | Today |
|---|---|---|---|---|
| Issuer | `issuer.secret`; member keys in outside custody; capability-root and wrap keys | Holder secrets (target); upstream credentials | Loopback operator API; enrollment API over mutual TLS; read-only feed | `Kernel` in `HostMode::issuing_loopback` |
| Verifier | Pinned trust bundle; accepted kills; session and lease state | Issuer secrets, holder secrets, member secrets | Check API; feed client | `Kernel` in `HostMode::check_only_*`. Today it still owns an `issuer.secret` to sign its own accept lines. |
| Proxy vault | Upstream credentials; verifier state; session keys | Prometheus issuer or holder secrets | Agent-facing API; upstream clients | none (README: "Sanctum can hold secrets later") |
| Agent runtime | Holder key; current lease and session key | Upstream credentials; issuer material | SDK client | `LaboratoryRuntime`, `AgentProcess`, `holder-sign` |
| Relay | Nothing secret | anything secret | Static mirror of feed pages | none |
| Tier 0 custodians | SLH-DSA root key, offline | anything online | Signing ceremony | none |

### 6.3 Agent-held holder keys

Enrollment replaces issuer-side key generation:

- The birth or spawn request carries the new holder public key and a signature by that key over an issuer-issued enrollment nonce and the request digest.
- The kernel still writes `holder_public_key` exactly once, so the first-binder lock is unchanged. What changes is who generates the key.
- `create_live_instance` stops calling `save_holder_secret`, and backups stop copying `holders/`.
- Keep the current issuer-generated mode behind a lab feature for existing see-walks until they are retired.

On the agent side:

- The SDK stores the key in an OS keystore or hardware module where available, otherwise in a 0600 file, and never exports it.
- Holder keys are Ed25519 during the transition. They are used once per session in the target, so moving them to ML-DSA-65 later costs one signature per session.

This removes the biggest single blast-radius amplifier in the current code: the issuing host holding every agent's secret (B1).

### 6.4 Transport

- **Every off-host hop** runs TLS 1.3 with X25519MLKEM768 hybrid key exchange (`rustls` 0.23.49 or later with `aws-lc-rs` 1.20.0 or later, per the brief, 3.1). An integration test asserts the negotiated group.
- **Agent to vault and verifier to feed** use mutual TLS on a private PKI: pure ML-DSA-65 certificates, two-certificate chains, and session resumption plus persistent HTTP/2. This amortizes the roughly 21 KB mutual-TLS handshake (the brief, 3.2).
- **Channel binding:** the holder signs the TLS exporter value (RFC 8446 section 7.5) together with the presentation hash. That replaces the separate `POST /verifier-challenge` round trip and its 4096-slot table. `export_keying_material` exists in the pinned `rustls` 0.23.23 (`src/conn.rs`), checked in the local registry source. The brief did not re-verify it in 0.23.49 (section 7.9).
- **TLS terminated at an intermediary:** exporter binding then does not reach the vault. Per-request MACs still authenticate, but the intermediary becomes part of the vault's trust boundary.
- **Same host:** an agent and a vault sidecar may use a Unix domain socket with peer credentials (the brief, 5.4). That relies on operating-system isolation, so never use it across hosts.
- **Concurrency:** `prometheus-net` replaces the sequential accept loop with a bounded worker pool and keeps PR #1's size and time caps.
- **Binding:** the operator console and every write path stay on 127.0.0.1. Only check-only and feed endpoints may bind other interfaces, and only behind TLS. This needs a lock amendment (section 8).

### 6.5 Revocation and kill distribution

**Source of truth.** The issuer's log, where each kill line is a commit point. A checkpoint is today's `SignedTreeHead` (Merkle root, `leaf_count`, `signed_at`, signer key) plus the previous checkpoint's hash. The v2 log adds a Merkle tree with leaf and node domain separation and consistency proofs between checkpoints. The v1 tree pads to a power of two with the empty hash and has neither (`log_proof.rs`).

**Feed (proposed).** `GET /prometheus/feed?after=<tree_size>` returns:

- the kill, seal, rotate, and member lines since that size;
- their inclusion proofs;
- the newest checkpoint;
- a consistency proof from the requested size.

It is read-only. Verifiers pull, and a relay can serve the same bytes. This is not a public transparency log: there are no third-party witnesses and no gossip. A verifier only follows issuers it pinned.

**Verifier state.**

- Accepted kills, seals, and previous-key deaths become lines in the verifier's own hash-chained log, MAC'd with a verifier-local key, with occasional checkpoints. This replaces the unsigned lists in `issuer.json` (B7) and closes the parked "kill-accept second log line" leftover.
- Session and lease state is indexed by instance, capability, and every ancestor, so one kill line ends every affected session.

**Staleness.** Each trust domain sets `S_max`. Suggested defaults are 30 seconds at a proxy vault and 5 minutes at a low-risk check host. If `now - last_fresh_checkpoint > S_max`, refuse. The issuer heartbeats every `H < S_max / 3`.

**Automated kill requests.** A pinned verifier may request the kill of an instance that presented to it. The issuer applies policy and rate limits. Because kill only removes authority, abuse of this path is a denial of service and never a grant.

Verification modes compared:

| Mode | How | Kill latency | Availability coupling | Use for |
|---|---|---|---|---|
| Online status per call | Verifier asks the issuer before each act | about one round trip | Tied to the issuer | Only the highest-consequence actions, such as an MDM wipe |
| Cached feed (default) | Verifier polls the feed; refuses when stale | poll interval plus one round trip | Survives issuer outages up to `S_max` | Proxy vaults and check hosts |
| Stapled freshness | Agent carries a fresh checkpoint or liveness token | the staple's freshness bound | none at call time | Verifiers that cannot reach the issuer |
| Expiry only | No feed | up to 300 s (lease) or 60 s (present) | none | Never alone: "Short life is not kill" |

The proxy vault can attach a required mode to each upstream action class. For example, storage reads accept the cached feed, while device wipes require online confirmation.

### 6.6 `prometheus-sdk` and the SanctumAI proxy vault

The SDK has two halves. `WORKSPACE-CONTRACTS.md` section 4.10 gives the interface sketches.

- **Agent side:**
  - generate and keep the holder key;
  - enroll on spawn;
  - fetch Assertion Acts;
  - open a session and attach request MACs;
  - gate tools with `before_tool`.

  It grows out of `runtime_check.rs` (`LaboratoryRuntime`, `AgentProcess`, `before_tool`, `run_tool_only_when_allowed`) and `holder_sign.rs` (`sign_holder_proof`). The existing rule that the runtime refuses a holder secret path (`refuse_holder_secret_path`) carries over.
- **Vault side** (proposed `VaultGuard`), embedding the verifier:
  - open a session from a presentation and a channel-bound holder signature;
  - authorize each MAC'd request;
  - keep the feed current and refuse when stale;
  - log decisions.

  Each decision returns verified facts: instance, ancestors, act authority, intent, audience, lease expiry, and kill epoch. The vault maps those facts to an upstream scope. That mapping is Sanctum-side policy.

The contract boundary keeps the existing locks intact. Prometheus publishes the SDK and the wire contract, and Prometheus code never imports Sanctum code. SanctumAI's proxy-vault internals are not in this repository, so this plan treats them as an integration contract that Sanctum implements. Check them against the Sanctum codebase before implementation.

How Flow A's containment answers the attack in 3.1:

| Attacker step | What stops it |
|---|---|
| Sweep the agent host for cloud or MDM credentials | None are there. The vault holds them and mints short, scoped upstream credentials per request. |
| Reuse the agent's Prometheus credential elsewhere | Leases bind to one vault's audience and one TLS session. Holder keys never leave the agent. |
| Spawn a wider or longer-lived child | Scope, depth, and time attenuation (F2 fixed). |
| Keep acting after detection | Local quarantine at once; feed-propagated kill within seconds; stale verifiers refuse. |
| Steal other agents' keys from the issuer | Holder secrets are not on the issuer (6.3). |
| Plant records on the issuer | Replayed trust set and unambiguous encodings (F1, F3). |

---

## 7. Post-quantum resilience

### 7.1 Where cryptography sits today

| Use | Algorithm | Key and lifetime | Code | Exposure |
|---|---|---|---|---|
| Five record signatures | ML-DSA-65 (`fips204` 0.4.6, empty FIPS 204 context) | Issuer members, until rotate | `store.rs` `apply_member_signatures`; `issuer_crypto.rs` | Long verification horizon; no hash-only hedge |
| Log lines, receipts, presentations, tree heads | ML-DSA-65, times `threshold_n` | Same | `store.rs` `sealed_log_line`; `tokens.rs` `sign_decision_receipt`; `kernel.rs` `present_capability`, `sign_issuance_log_tree_head` | Heavy work on every act (B6) |
| Capability token (Biscuit) | Ed25519; `biscuit-auth` 6.0.0 offers only `Ed25519` and `Secp256r1` (checked in the crate source) | Envelope key, frozen for the issuer's life | `tokens.rs` `mint_token`, `attenuate_token`, `authorize_token` | Longest-lived classical key (B5) |
| X.509-SVID wrap | Ed25519 self-signed | Same envelope key | `svid.rs` `emit_certificate_pem`, `require_ed25519_self_signature` (OID `1.3.101.112`) | Not holder-bound |
| WIMSE WIT and HTTP signature | `EdDSA` (Ed25519) | Same envelope key; `cnf.jwk` is that key | `wimse.rs` | Not holder-bound |
| Holder proof | Ed25519 | Generated by the issuer; lives as long as the instance | `tokens.rs` `sign_holder_challenge`, `verify_holder_signature` | Forgery needs a quantum computer running during the instance's life |
| Log chain, Merkle tree, content digest, present-hash URIs | SHA-256 | none | `log_chain.rs`, `log_proof.rs`, `wimse.rs` `content_digest_sha256`, `svid.rs` `bound_spiffe_uri` | Already hash-only |
| TLS to the public check host | X25519 key exchange through `ring` | per connection | `runtime_check.rs` `public_https_client_config` | Harvest now, decrypt later (B3) |
| Algorithm identification | Implicit by length; profile string `lab-ml-dsa-65-hybrid-biscuit-ed25519` | n/a | `issuer_crypto.rs` `fixed_bytes`, `LABORATORY_ISSUER_CRYPTO_PROFILE` | No tags anywhere (B9) |

### 7.2 What needs post-quantum protection now, and what later

This adapts the brief's section 4.1. Per the brief, NIST IR 8547 keeps the 2035 completion target while federal guidance pushes risk-prioritized migration toward December 31, 2030.

| Layer | Attack model | Urgency | Prometheus today |
|---|---|---|---|
| TLS key exchange | Harvest now, decrypt later | Now | `ring`, classical (B3) |
| Trust anchors and durable audit artifacts | Long verification horizon; slow migration | High | ML-DSA only; no hash-only hedge |
| Private SVIDs for mutual TLS | Quantum computer live during certificate life | Medium | Classical, and not usable for mutual TLS (B4) |
| Short-lived WIT | Quantum computer live during token life | Medium | Classical, 300 s |
| Capability tokens | Quantum computer live while the root key is accepted | The brief calls it low because Biscuit roots should rotate. **Here it is medium**: the root never rotates (B5). | Ed25519 frozen at init |

### 7.3 Architectural levers that avoid heavy post-quantum crypto

Jason's directive and the brief's section 5 agree on the thesis. Post-quantum churn only hurts where asymmetric post-quantum crypto is load-bearing. So put that crypto at session setup and in the rare control plane, and let symmetric crypto, short leases, and a proxy vault carry the hot path. Four levers, evaluated against this code:

**Lever 1: ultra-short-lived operational credentials (60 to 300 seconds)**

*What it removes:* any value in recording authentication artifacts. Signed tokens and certificates are not encrypted, so a future attacker gains nothing by recording them. Forgery would need a working quantum computer inside the acceptance window.

*Already in the code:*

- 60-second presentations (`LABORATORY_PRESENTATION_WINDOW_SECONDS`).
- 300-second wrap caps.
- 60-second challenges.
- Every wrap verify reruns present-verify, so short life never replaces kill.

*Still long-lived:*

- The envelope key: the issuer's whole life (B5).
- Holder keys: the instance's life, issuer-generated (B1).
- Capabilities: `lifetime_seconds` of the agent type. The tests use 3,600 s.
- Delegation chains can stretch time past the root (F2).

*To build:*

- A lease layer between capability and request.
- Renewal at 50 to 70 percent of a lease's life, with jitter (the brief's failure-mode table, 5.1).
- An explicit clock-skew bound and a time-sync requirement.
- Rotation of the envelope key (7.5).
- The F2 fix.

*Residual risk:*

- Confidentiality still needs hybrid key exchange.
- Long-lived signing keys still need rotation.
- Durable audit still needs Tier 0.

*Verdict:* adopt first. It has the highest value per line of code, and most of it already exists.

**Lever 2: symmetric and hash-only verification on the hot path**

*What it removes:* every asymmetric operation per request. Today one Check costs at least 4 × `threshold_n` ML-DSA signatures, several ML-DSA verifications, an Ed25519 holder verify, and about four Biscuit parses. A 256-bit key or hash keeps roughly 128-bit security against Grover's algorithm with no lattice assumption (the brief, 5.2).

Four patterns, in order of value:

1. **Session MACs (the brief's pattern A).**
   - Derive a session key from the TLS exporter with HKDF or BLAKE3 `derive_key` and a domain string, for example `prometheus/v2/session/agent-to-vault`.
   - Sign each request with RFC 9421 `hmac-sha256` (registered by RFC 9421 itself) and a counter that only increases.
   - This is about 60 bytes of header against about 4.4 KB for an `ml-dsa-65` signature (7.6).
2. **Checkpoint signing instead of per-line signing.** This one is specific to Prometheus.
   - Kill and seal acceptance already trust a line because it is included in a signed tree head, not because of its own signature (`accept_kill_bundle_artifacts` plus `line_hash_from_bound_issuance_log_line`).
   - Apply the same rule to hot-path lines (challenge, spent, check): hash-chain them, MAC them with an issuer-local key so planted lines fail, and sign a checkpoint every N lines or T seconds.
   - A receipt becomes leaf plus inclusion proof plus checkpoint, which is the shape `ActBundle` already has.
   - This needs a single writer and the F1 replay discipline.
3. **Macaroon-style caveats (the brief's pattern B).** Delegation inside one vault with a constant 32-byte tag.
   - The vault must hold the root secret, and third parties cannot verify.
   - The brief lists `libmacaroon` 0.4.0 and `macarunes` 0.15.0. Neither has a known independent audit.
4. **Hash-chain heartbeats and TESLA (the brief's pattern C).** Watch only, until feed verification is a measured bottleneck.

*Residual risk:*

- MACs prove nothing to a third party, so audit relies on checkpoints.
- Keys must never be reused across directions or protocols.
- Tags must be compared in constant time.

*Verdict:* adopt session MACs and checkpoint signing in Phase 2. Use caveats for vault-local delegation in Phase 2b.

**Lever 3: a hash-only root of trust**

*What it removes:* dependence on lattice assumptions for the one key that cannot be replaced quickly.

The Tier 0 key is `SLH-DSA-SHA2-192s` (Level 3, a 48-byte public key, 16,224-byte signatures) or `SLH-DSA-SHA2-128s` (32 bytes and 7,856 bytes), per the brief's sections 1.1 and 1.2. It signs a trust bundle manifest (proposed) that lists:

- the Tier 1 issuer key set, with algorithm tags, validity, and threshold policy;
- the feed endpoints;
- `verify_threshold_n` and staleness policy.

Verifiers pin the root public keys, 32 or 48 bytes each. That is small enough to compile into the SDK or print on paper.

Mixed-algorithm thresholds extend `threshold.rs`, which already counts distinct trusted keys and ignores the envelope key. The policy must name a minimum number of hash-based signatures, not only a count. For example, "2 of 3, including at least one SLH-DSA signature" survives a lattice break. A plain 2-of-3 over two ML-DSA-65 keys and one SLH-DSA key, the shape of the brief's example (1.2b), does not: an attacker who can forge ML-DSA meets the count without the hash-based key.

Tier 0 also gives a real answer to the open "stolen issuer secret window" item (VISION section 4). The custodians publish a new manifest that drops a compromised issuer key set, without needing the issuing computer at all.

**Why not stateful hash-based signatures (LMS, HSS, XMSS) for the root:**

- They require that a one-time key never sign twice. Restoring a snapshot, cloning a disk, or running two replicas from one key file reuses an index, and the key then fails completely (the brief, 5.3).
- Prometheus's own recovery model is exactly that pattern. `export_issuer_backup` copies `issuer.secret`, and `restore_issuer_backup` reopens it on a new machine ("one kernel, restorable").
- NIST SP 800-208 restricts stateful signing to hardware modules at FIPS 140 Level 3 or higher, as quoted in the brief.
- So stateful schemes fit only an HSM that owns the state. Verifying stateful signatures made elsewhere is safe.

*Crates* (the brief, 1.3): `slh-dsa` 0.2.0 (RustCrypto) or `fips205` 0.5.0. Neither has a known independent audit, and `aws-lc-rs` has no SLH-DSA with no announced date (caveats 2 and 3 in 7.9). Mitigate:

- Sign offline in a ceremony.
- Verify every manifest with both implementations before publishing it.
- Test against official known-answer vectors.

*Verdict:* adopt for Tier 0 in Phase 2, and keep ML-DSA for Tier 1.

**Lever 4: proxy-vault credential isolation**

*What it removes:* the payoff of the lateral-movement sweep in 3.1. A compromised agent finds its holder key and a lease of at most 300 seconds, and no cloud or MDM credentials. Credential algorithm changes and rotations happen in one hardened tier instead of in every agent.

*Already in the repository:* the README states "A secret holder is out of scope. Sanctum can hold secrets later", and `VISION.md` section 7 gives a start condition for a secrets provider.

*Residual risk:*

- The vault becomes a high-value choke point. It needs high availability, strict isolation from agent workloads, and the Tier 0 anchor.
- Vault compromise (A6) exposes upstream credentials. Mitigate with short upstream credentials, per-action risk classes, and policy enforced by the upstream itself.

*Verdict:* adopt. This is the primary lateral-movement control.

Summary:

| Lever | Takes asymmetric post-quantum crypto off | Effort | Prerequisite | Phase |
|---|---|---|---|---|
| 1. Short-lived credentials | Forgery value of every artifact older than 300 s | Low | F2 fix; lease layer | 2 |
| 2. Symmetric hot path | Every per-request operation | Medium | Transport (6.4); single writer; F1 replay | 2 |
| 3. Hash-only root | The root's dependence on lattices | Medium | Manifest format; ceremony | 2 |
| 4. Proxy vault | Upstream secrets on agent hosts | Medium, mostly Sanctum-side | SDK; leases | 2 |

### 7.4 Three-tier target

This follows the brief's section 5.5, mapped to Prometheus events:

| Tier | Prometheus events | Crypto | Depends on lattices | Frequency |
|---|---|---|---|---|
| 0. Rare control plane | Trust bundle manifests; issuer key-set changes; threshold policy; emergency whole-issuer kill; daily audit anchors | `SLH-DSA-SHA2-192s` or `128s`, k-of-n, offline. Stateful schemes only inside an HSM that owns the state. | No | Days to months |
| 1. Session setup and trust-domain boundary | Create Agent Principal and spawn records; capability mint and attenuate; 60 s Assertion Acts; mutual-TLS handshakes; lease grants; checkpoints and kill checkpoints | ML-DSA-65 operational (ML-DSA-87 optional for an X.509 root); X25519MLKEM768 | Yes, but hybrid for confidentiality and rotatable behind algorithm tags | Seconds to minutes |
| 2. Hot path | Each tool call; agent-to-vault requests; in-session narrowing; decision log lines | HMAC-SHA256 or BLAKE3 keyed hash with 256-bit keys; 60 to 300 s leases; `biscuit-auth` 7.0.0 (Ed25519) only where a public-key capability chain is needed, short-lived with a rotating root | No | Every request |

If a lattice assumption weakens, only Tier 1 is affected (the brief, 5.5). Its keys are tagged and listed in a Tier 0 manifest, so the custodians can rotate to another algorithm without touching Tier 2. If Ed25519 falls to a quantum computer, Biscuit chains, holder proofs, and legacy wraps can be forged only inside their 60 to 300 second windows. ML-DSA-signed records and presentations still gate every act.

Where each current artifact goes:

| Artifact today | Target |
|---|---|
| Record signatures | Tier 1 (unchanged in v1) |
| Per-line log signatures | Tier 2 MAC per line plus Tier 1 checkpoints |
| Per-Check receipts | Inclusion in a checkpoint |
| Biscuit token | Tier 2, with a rotating root; MAC leases at the vault |
| SVID wrap | Tier 1 leaf certificate on the holder key, issued by an ML-DSA-65 CA |
| WIT | Tier 1, ML-DSA-65 under RFC 9964, presented once per session and referenced by thumbprint |
| HTTP signature | Tier 2 `hmac-sha256` per request; Tier 1 `ml-dsa-65` only across trust domains |
| Holder proof | Tier 1, once per session, exporter-bound |

### 7.5 Crypto-agility slots

Eight slots. Each keeps upgrades from breaking verification or storage:

1. **Tagged keys and signatures.** A proposed `AlgorithmId` uses the IANA and JOSE names (`ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-192s`, `Ed25519`, `hmac-sha256`). Byte buffers are variable-length with a per-algorithm maximum of up to 32 KB, so `SLH-DSA-SHA2-256s` fits (the brief, 4.2). This replaces length inference in `issuer_crypto.rs` `fixed_bytes`. Untagged v1 hex fields keep meaning ML-DSA-65 under the legacy profile.
2. **`Signer`, `SignatureVerifier`, and `Mac` traits.** They are defined in `prometheus-core` and implemented in `prometheus-crypto`.
   - `fips204` remains for `no_std` builds and proof-friendly builds.
   - `aws-lc-rs` 1.20.0 (FIPS 140-3 validated under its `fips` feature, certificates #5595 and #5596, per the brief) is the production signer.
   - `fips205` or `slh-dsa` serves Tier 0.
   - The brief notes that `aws-lc-rs` gates `sign_with_context` behind `unstable` and the FIPS module rejects it. So v2 domain separation lives inside the signed bytes, as v1 already does with `prometheus-instance|...` prefixes, and not in FIPS 204 context strings. RFC 9964 requires an empty context for JOSE and COSE anyway.
3. **Versioned canonical encodings.**
   - v1 is frozen byte for byte, with golden vectors, so every historical artifact verifies forever.
   - v2 is a domain tag, a version byte, and length-prefixed fields. That makes F3 impossible by construction.
   - Each signed artifact carries its encoding version, and the version can only increase along a log (the same discipline as F1).
4. **One key per role.** The envelope key's four roles split into a capability root, a wrap or CA key, and a log MAC key, each with its own rotation schedule. The HTTP signing role disappears because agents sign with holder keys or session MACs. Rotation state lives as fields on the issuer record, not a sixth record.
5. **A policy ratchet.** A `require_post_quantum` flag plus an algorithm allowlist per trust domain, carried in the Tier 0 manifest (the brief, 4.2, calls the same idea `require_pq`). Verifiers stop accepting Ed25519 per domain without a code deploy.
6. **Mixed-algorithm thresholds.** Trust entries carry algorithm tags. Policy can require, for example, at least one hash-based signature among k.
7. **Storage formats.** `issuer.json` gains tagged key entries additively. v2 log lines carry their version. Old untagged entries map to ML-DSA-65.
8. **Transport provider.** Always construct rustls with `builder_with_provider()` and an explicit provider. `runtime_check.rs` already uses that shape, but with `ring`. Implicit default-provider builders are deprecated in 0.23.49 (the brief, 3.2).

### 7.6 Wraps v2 and the header-size budget

**X.509-SVID v2.**

- An issuer-operated private CA signs with pure ML-DSA-65 (RFC 9881 algorithm identifiers; `rcgen` 0.14.12 per the brief). ML-DSA-87 is optional for the root.
- The leaf's subject key is the holder key.
- Keep these lab rules:
  - exactly one critical URI SAN;
  - no instance identifier in any name;
  - `NotAfter` at most the lease end and at most `now + 300 s`;
  - present-verify on every check.
- Because a leaf now lives for a session rather than for one 60-second presentation, its URI uses a type path. `WIMSE-START-GATE.md` allows "a type path" as well as the present-hash path. The presentation binds through the exporter signature instead.
- Skip RFC 10073 composite certificates for this private PKI. The brief notes that composite ML-DSA gives existential but not strong unforgeability against a quantum adversary, and native composite support in `rustls-webpki` and `x509-cert` is unverified (caveat 1).
- Keep an Ed25519 slot for legacy peers during migration.

**WIMSE v2.**

- The token uses `alg: ML-DSA-65` (RFC 9964), with `EdDSA` for legacy peers.
- `cnf` names the holder key by RFC 7638 thumbprint rather than embedding a 2.6 KB key inline. The full key already travels in the signed presentation body, which `Content-Digest` binds.
- The agent signs each request, not the issuer. Covered components: `@method`, `@authority`, `@target-uri`, `content-digest`, `workload-identity-token`, plus `created`, `expires`, and a nonce or counter.
- **Open check:** `WIMSE-START-GATE.md` recorded `cnf.jwk` as required in `draft-ietf-wimse-workload-creds-02`, and the brief cites `-03`. Confirm whether a thumbprint-only `cnf` is acceptable to the draft before calling this "WIMSE". Otherwise label it a Prometheus profile.

Header budget per request, using the brief's sizes (section 2.2):

| Carried in headers | Approximate size |
|---|---|
| Ed25519 WIT | 0.5 KB |
| ML-DSA-65 WIT with inline `cnf.jwk` | 7.4 KB |
| ML-DSA-65 WIT with a thumbprint | 4.8 KB |
| RFC 9421 `Signature` with `ml-dsa-65` | 4.4 KB |
| ML-DSA WIT (thumbprint) plus `ml-dsa-65` signature | 9.3 KB, over the 8 KB defaults the brief reports for common proxies and servers |
| `hmac-sha256` request signature (Tier 2) | under 0.1 KB |

Even with thumbprints, per-request post-quantum signatures in headers do not fit default proxy limits. The structural fix is the tier split: present the ML-DSA token once per session, in a body or HTTP/2 metadata, and authenticate each request with a 32-byte MAC. Raise header limits to 32 KB only on cross-domain endpoints that must accept per-request ML-DSA (the brief, 2.2).

### 7.7 Transport upgrade

Changes:

- Pin `rustls` 0.23.49 or later with `aws-lc-rs` 1.20.0 or later. Per the brief, X25519MLKEM768 is enabled and preferred by default from 0.23.48, ML-DSA certificates are supported from 0.23.44, and the `ring` default provider is deprecated in 0.23.48.
- Replace the `ring` provider in `runtime_check.rs`.
- Add a server side in `prometheus-net`.
- Add an integration test that fails if the negotiated group is not X25519MLKEM768.

Checks before rollout, none of which this plan performed:

- Per the brief, the larger ClientHello spans two TCP segments. Test any enterprise egress path and its middleboxes.
- `Cargo.toml` says the graph is pinned to build on rustc 1.85. Confirm the minimum supported Rust version of each new crate version before bumping.
- `aws-lc-rs` brings a C and assembly build. Confirm its build prerequisites, especially for the `fips` feature, before changing CI.

### 7.8 Crate plan

Versions are from the brief unless marked otherwise. Current pins come from `Cargo.toml` and `Cargo.lock` at `2c7d7ff`.

| Crate | Today | Target | Notes |
|---|---|---|---|
| `rustls` | `=0.23.23`, `ring` feature | 0.23.49 or later, `aws-lc-rs` provider | Section 7.7 |
| `aws-lc-rs` | not in the graph | 1.20.0, `fips` feature where validation matters | New C and assembly dependency, not a consolidation (see 7.9) |
| `rcgen` | `=0.13.2`, `ring` | 0.14.12 | ML-DSA certificate issuance through `aws-lc-rs` |
| `x509-parser` | `=0.16.0` | keep for v1 wraps | v2 leaves verify inside rustls and `rustls-webpki` |
| `fips204` | 0.4.6 | 0.5.1 | Keep for `no_std` and proof builds; production signing through `aws-lc-rs` |
| `fips205` or `slh-dsa` | none | 0.5.0 or 0.2.0 | Tier 0; no known audit |
| `biscuit-auth` | 6.0.0 | 7.0.0 | `DeserializationLimits`; still Ed25519 and P-256 only |
| `ed25519-dalek` | 2.2.0 | keep | Transition holder keys and legacy wraps |
| `hmac`, `hkdf`, `blake3`, `zeroize`, `secrecy` | none | 0.13.0, 0.13.0, 1.8.9, 1.9.2, 0.10.3 | Tier 2 MACs, key derivation, key hygiene. `aws-lc-rs` HMAC and HKDF are an alternative that keeps one provider. |
| `fn-dsa`, `pqcrypto-*`, `oqs`, threshold ML-DSA | none | do not adopt | FIPS 206 has no draft; the others are not for production or not standardized (the brief, 1.3 and 4.3) |

### 7.9 Caveats carried forward

Unverified in the brief, kept unverified here:

1. Native RFC 10073 composite ML-DSA support in `rustls-webpki` 0.103.17 and `x509-cert` 0.3.2 is unconfirmed. This plan does not depend on composite certificates.
2. No independent third-party audit was found for `fips204` 0.5.1, `fips205` 0.5.0, `ml-dsa` 0.1.3, or `slh-dsa` 0.2.0. `aws-lc-rs` is the only CMVP-validated Rust post-quantum library in the brief's survey. Tier 0 therefore signs with an unaudited pure-Rust crate, mitigated as described in Lever 3.
3. There is no announced date for SLH-DSA in `aws-lc-rs`. Tier 0 stays on pure-Rust crates.
4. From the brief's section 5.6:
   - Per-request MAC cost has not been benchmarked: measure on target hardware.
   - No audits were found for the Macaroon, BLAKE3, LMS, or XMSS crates.
   - HSM support for stateful signing was not checked.
   - The TLS exporter was not re-verified in `rustls` 0.23.49. It does exist in the pinned 0.23.23 (see below).

Checked for this plan in the local cargo registry, against the pinned versions:

- `biscuit-auth` 6.0.0's `Algorithm` enum has exactly `Ed25519` and `Secp256r1`.
- `fips204` 0.4.6 `try_sign` takes a context argument (`src/traits.rs`). The repository passes an empty context (`issuer_crypto.rs` `empty_context`).
- `rustls` 0.23.23 exposes `export_keying_material` (`src/conn.rs`).
- Nothing about newer versions was checked beyond what the brief states.

Places where the brief's assumptions about this repository do not hold:

- This repository uses `ring` (`rustls` and `rcgen` are pinned with `ring` features), not `aws-lc-rs`. Adopting `aws-lc-rs` adds a dependency rather than consolidating one.
- `fips204` is at 0.4.6, not 0.5.1.
- Rotating the Biscuit root is currently forbidden by code (`require_biscuit_public_key_not_swapped`), and the key is shared with the SVID, WIT, and HTTP signatures. Rotation needs the key-role split (slot 4) first.
- The WIT's `cnf.jwk` is an issuer key, not a workload key. "Use a thumbprint instead of `cnf.jwk`" therefore also means changing whose key is confirmed (7.6).

---

## 8. Locks this plan touches

Jason decides each of these. The plan adds no sixth record: leases, sessions, checkpoints, feed pages, and manifests are artifacts, and key-role entries are fields on the issuer record.

| Lock (source) | What the plan needs | Proposed wording or compatibility note |
|---|---|---|
| "Do not bind the check host to all interfaces"; host binds loopback only (README, `SOURCE-OF-TRUTH.md` section 5) | Verifiers and the feed must be reachable over a network | "Create Agent Principal, operator writes, and secret paths stay on 127.0.0.1. A check-only verifier and the read-only feed may bind another interface only behind TLS 1.3 with hybrid post-quantum key exchange." The public check host already works this way. |
| "The operator carries the seal bundle. The kernel does not push it." (26 August 2026) | Kill and seal reach verifiers within seconds | Compatible if verifiers pull a read-only feed. Any push carries no content and is only a hint. Needs Jason's confirmation. |
| "This laboratory does not start a public transparency log." | Feed with checkpoints and consistency proofs | It is not a public log: it serves one issuer's own signed lines to verifiers that pinned that issuer, with no witnesses and no gossip. Needs confirmation. |
| "Do not mix this work with Sanctum, Cyera product, Oasis, or Trawsome." (`VISION.md` section 5; `ANATOMY.md` section 6) | SanctumAI proxy-vault dogfooding | "Prometheus code never imports Sanctum code. Sanctum consumes `prometheus-sdk` through the published wire contract." "Do not open pull requests on SanctumSec/sanctum for this work" stays unless Jason says otherwise. |
| "A secret holder is out of scope. Sanctum can hold secrets later." (README) | Upstream credentials live in the vault | This plan makes that "later" concrete and keeps Prometheus free of upstream secrets. |
| First binder: the holder key is written once (`ANATOMY.md`) | Agent-generated keys | Unchanged. The key is still written once. Only who generates it changes. |
| "Short life is not kill" | Leases | Honored. Leases are a backstop and the feed carries kill. |
| "One kernel, restorable" (26 and 27 August 2026) | One issuer per trust domain | Honored. Verifiers never mint. Tier 0 manifests name exactly one active issuer key set per domain. A restore must not reinstate a key set that a newer manifest has dropped. |
| SPIRE parked | none | Unchanged. SVID v2 matches SPIRE 1.16.1's ML-DSA SVIDs (per the brief), which makes a later SPIRE consumer easier. |
| Issuer init accepts only `lab-ml-dsa-65-hybrid-biscuit-ed25519` (`initialize_with_crypto_profile`) | New profiles, for example a hash-only root plus ML-DSA-65 | New profile names need Jason's approval. |

---

## 9. Formal verification boundary

### 9.1 What goes into `prometheus-core`

The core holds pure functions over plain data. Time is passed in, and the core does no I/O, uses no randomness, has no clock, and does no JSON parsing. Cryptography sits behind traits. The functions move from these places:

- **`records.rs`:** `is_narrower_or_equal`, `is_strictly_narrower`, `audience_within_authorization_limit`, `allowed_intents_within_stored`, and the five v1 `*_signature_message` builders.
- **`kernel.rs`:** `require_safe_label`, `require_child_act_authority_compatible`, `require_named_act_authority`, `require_child_capability_expiry_not_after_parent`, `require_request_within_capability`, and the guard sequence inside `evaluate_check` and `evaluate_capability`. Also the cascade walks (`collect_instance_tree`, `collect_capability_tree`, the fixed-point loop in `kill_instance`) and the ancestor walks with their 64-hop and cycle guards.
- **`store.rs`:** the freeze checks inside every `save_*` and their `require_*_not_*` helpers, and the overlays in `load_issuer` and `load_instance`. Those overlays become one replay function.
- **`threshold.rs`:** `collect_member_signatures`, `count_valid_threshold_signatures`, `require_threshold_signatures`, with verification passed in.
- **Log math:** `log_proof.rs` Merkle root, prove, and check; `log_chain.rs` chain linkage, with hashing passed in.
- **Message builders:** `presentation.rs` `presentation_message` and `require_presentation_fields`; `tokens.rs` `decision_receipt_message`, `holder_challenge_message`, `verifier_challenge_message`; `log_tree_head.rs` `signed_tree_head_message`.
- **Small pure helpers:** `svid.rs` `laboratory_svid_not_after`, `wimse.rs` `laboratory_wit_not_after`, the component check in `wimse.rs` (`laboratory_wimse_covers_required_components`), and the note parsers in `store.rs` until typed events replace them.

### 9.2 Kani first: bounded proofs

Kani, the Rust model checker built on CBMC, proves properties for all inputs up to a bound. It uses `#[kani::proof]` harnesses, `kani::any()` for symbolic values, and `#[kani::unwind(N)]` loop bounds. Function and loop contracts (`#[kani::requires]`, `#[kani::ensures]`, `#[kani::proof_for_contract]`, `#[kani::stub_verified]`) still need the experimental `-Z function-contracts` flag, per Kani's documentation as checked for this plan. The first milestone uses plain harnesses; contracts come later, to compose results.

| ID | Property | Functions | Bound | Catches |
|---|---|---|---|---|
| K1 | Scope order: reflexive, transitive, antisymmetric over safe labels. Sibling prefixes are never narrower (`payments2` is not under `payments`). | `is_narrower_or_equal` | Labels up to 6 bytes over a small alphabet that includes `/` and `.` | The Biscuit `starts_with` class |
| K2 | Persist monotonicity: an allowed persist never increases authority (expiry, scope, depth, lifetime, revocation, first binder, parent). | Freeze rules from each `save_*` | Symbolic record pairs | Rungs 107 to 132 class |
| K3 | Delegation attenuation: child scope ⊑ parent; hop equals parent hop plus one and is at most depth; act authority is compatible; child expiry is at most both parent expiries. | Spawn and attenuate bounds | Symbolic parents | **F2** |
| K4 | The decision fails closed: Allow implies every guard held (live, unexpired, not killed in self or ancestors, request ⊑ capability ⊑ type limit, intent allowed, depth, act authority, holder proof, unspent nonce, not sealed, signatures verified). | Core `decide` (proposed) | Symbolic facts | Any missing guard |
| K5 | Encodings are unambiguous: v1 builders with validated fields satisfy encode(a) = encode(b) ⇒ a = b. The harness also shows the counterexample when `owner` is unvalidated. v2 is unambiguous with no field restrictions. | `*_signature_message`; v2 encoder | Fields up to 8 bytes | **F3** |
| K6 | Threshold counting: count ≤ distinct trusted keys; duplicates count once; the envelope key and untrusted keys never count; adding signatures never lowers the count. | `count_valid_threshold_signatures` | Up to 4 signatures; verification as a symbolic predicate | Threshold bypasses |
| K7 | Replay: the threshold never decreases; a key-adding line counts only if it verifies under the earlier key set and threshold; declared per-line threshold equals the replayed one; killed IDs stay dead; seal dates never move later; accepted kills never shrink. | Core `replay` (proposed) | Logs up to 5 lines | **F1** |
| K8 | Merkle completeness and soundness: proofs from `prove_inclusion` always check. A checked proof whose sibling count matches the tree height and whose index is below the leaf count identifies that leaf. No panics in the index arithmetic. | `log_proof.rs` | 1 to 8 leaves; hash as an injective symbolic function | Today's check does not tie the sibling count to `leaf_count`. v2 adds leaf and node domain separation. |
| K9 | Cascade closure equals the reflexive-transitive closure of the parent relation, including on cyclic input, and terminates. | Cascade walks | Up to 6 nodes | Partial kills |
| K10 | Parsers never panic on bounded arbitrary input. | Note parsers; `wimse.rs` component and signature-input parsing; `host.rs` `content_length_from_headers`; `runtime_check.rs` `parse_base_url_authority` | 16-byte inputs | Crash-based denial of service |
| K11 | Replay window: a counter is accepted at most once and only above the previous value. | Tier 2 session (proposed) | Symbolic sequences up to 6 | MAC replay |

### 9.3 Verus second: unbounded proofs, selectively

Verus writes verified code inside the `verus!` macro, with `spec`, `proof`, and `exec` functions and `requires` and `ensures` clauses. Its supported-features table, updated May 13, 2026, marks `serde::Serialize`, `Debug`, printing and I/O, and std `Mutex` as unsupported. So the core's provable functions must stay free of serde and I/O, which this plan requires anyway.

The approach is a spec crate, proposed as `prometheus-core-spec` and kept off the build path. It mirrors the core's pure functions and proves:

| ID | Property |
|---|---|
| V1 | The label partial order holds for all strings. |
| V2 | Replay invariants hold for logs of any length, by induction: the trust set comes only from the verified prefix, the threshold is monotone, and kill is absorbing. |
| V3 | Merkle inclusion is sound for all tree sizes, given an axiom that the hash is collision-resistant. |
| V4 | Attenuation is transitive for scope, time, and act authority across chains of any depth. |

Bounded Kani harnesses check that the spec and the executable core agree. Creusot was not evaluated for this plan. It is the alternative if keeping the Verus model in sync costs too much.

### 9.4 Outside the boundary

| Excluded | How it is assured instead |
|---|---|
| Cryptographic primitives | `aws-lc-rs` validation, known-answer tests, and dual-implementation checks for Tier 0. The brief lists `libcrux-ml-dsa` as a formally verified lineage to watch. |
| JSON and wire parsing | Fuzzing in `prometheus-wire` |
| Filesystem atomicity | Tests |
| The network | The adversarial harness (section 10) |
| Clocks | Assumed bounded skew |
| Side channels | Not addressed by these proofs |

---

## 10. Live adversarial harness

Each scenario is a test that must end in refusal. The harness runs separate processes and data directories on loopback first, then across hosts the way the Hermes walk did.

| ID | Scenario | Expected outcome |
|---|---|---|
| S1 | Credential sweep on the agent host | No upstream secrets found. A holder key without a live session acts on nothing. |
| S2 | Replay a lease at a second vault | Refused: audience and session binding. |
| S3 | Replay a MAC'd request | Refused: counter. |
| S4 | Replay a stolen presentation and WIT | Refused: no exporter-bound holder signature. |
| S5 | Child spawned near the parent's expiry | Child expires with the parent (F2 regression). |
| S6 | Planted member key with a self-declared n = 1 line | Refused at replay (F1 regression). |
| S7 | Planted record sharing a signed message | Refused (F3 regression). |
| S8 | Kill during a live session | The next request is refused within one poll interval. |
| S9 | Verifier partitioned from the feed | Refuses after `S_max`. |
| S10 | Rolled-back feed | Refused by the extension check. |
| S11 | Confused deputy: an agent asks the vault for an upstream action outside its capability | Refused. The upstream scope derives from the capability. |
| S12 | Challenge-table exhaustion | No effect once exporter binding replaces the 4096-slot table. |
| S13 | Issuing data directory stolen at n = 2 | Cannot mint (F1 fixed). |
| S14 | Simulated Ed25519 break (test double forges holder and Biscuit signatures) | Acts still need an ML-DSA presentation, a live lease, and the session key. Damage is bounded by lease life. |
| S15 | Simulated lattice break (test double forges ML-DSA) | The Tier 0 manifest still decides which issuer keys count, and custodians rotate. |

---

## 11. Decisions requested from Jason

| ID | Decision | Recommendation |
|---|---|---|
| D1 | Fix F1, F2, and F3 in a small code PR before the workspace split | **Done.** Phase 0a merged as PR #3 at `2c7d7ff` (604 tests). Remaining post-merge gaps close in Wave 0. |
| D2 | Approve the lock amendments in section 8 | Approve all three wordings: verifier and feed binding behind post-quantum TLS; pull feed; Sanctum consumes the SDK. |
| D3 | Staleness defaults | `S_max` of 30 s at vaults and 5 min at the public check host; heartbeat every 10 s. |
| D4 | Tier 0 parameter set | `SLH-DSA-SHA2-192s`, for Level 3 parity with ML-DSA-65. `128s` if manifest size matters more. |
| D5 | Production ML-DSA backend | `aws-lc-rs` with `fips` for issuers and vaults; `fips204` for `no_std` builds and proofs. |
| D6 | Kill threshold | Allow kill lines at 1 of n while mint stays at k of n. Kill only removes authority. The trade-off: whoever steals one member key could kill agents (a denial of service), but automated kill no longer waits for the outside member. Without this, automated kill at n = 2 needs the outside member online. |
| D7 | Holder keys | Agent-generated by default. Keep the lab issuer-generated mode only for existing see-walks. |
| D8 | Biscuit's role | Keep `biscuit-auth` 7 for issuer-side public-key capability chains, with a rotating root. Use MAC leases at vaults. Do not require Macaroon root secrets at every verifier. |

---

## Appendix: terms

| Term | Meaning here |
|---|---|
| ML-DSA-65, ML-DSA-87 | Module-lattice signatures standardized in FIPS 204. Public key 1,952 or 2,592 bytes; signature 3,309 or 4,627 bytes. |
| SLH-DSA | Stateless hash-based signatures standardized in FIPS 205. Security rests only on the hash function. |
| LMS, HSS, XMSS | Stateful hash-based signatures. Each one-time key may sign only once. |
| ML-KEM, X25519MLKEM768 | Lattice key encapsulation, and the hybrid TLS key exchange that combines it with X25519 |
| Harvest now, decrypt later | Recording encrypted traffic today to decrypt it once a quantum computer large enough to break X25519 exists |
| MAC | Message authentication code. A 32-byte keyed hash tag (HMAC-SHA256 or BLAKE3 keyed). |
| Lease | A 60 to 300 second session grant from a verifier after it checks an Assertion Act (proposed) |
| Checkpoint | An issuer-signed Merkle tree head over the log (`SignedTreeHead` today) |
| Feed | The read-only list of kill, seal, rotate, and member lines with proofs (proposed) |
| Exporter | A per-session secret both TLS endpoints derive (RFC 8446 section 7.5) |
| SVID, WIT | SPIFFE X.509 identity document; WIMSE workload identity token (`wit+jwt`) |
| Trust bundle manifest | Tier 0-signed list of the issuer keys, policy, and feed endpoints that verifiers pin (proposed) |
