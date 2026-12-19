//! Phase 0 golden vectors from docs/WORKSPACE-CONTRACTS.md §7.5,
//! generated against the 2c7d7ff / 604-test v1 behavior.

use chrono::{TimeZone, Utc};
use prometheus_identity::host::{laboratory_well_known_check_document, HostMode};
use prometheus_identity::kernel::Kernel;
use prometheus_identity::log_chain::{line_hash_content, sha256_hexadecimal};
use prometheus_identity::log_proof::{merkle_root_from_line_hashes, prove_inclusion};
use prometheus_identity::log_tree_head::signed_tree_head_message;
use prometheus_identity::presentation::presentation_message;
use prometheus_identity::records::{
    agent_type_issuer_signature_message, capability_issuer_signature_message,
    chain_issuer_signature_message, instance_issuer_signature_message,
    issuance_log_line_issuer_signature_message, AgentType, Capability, Chain, Instance,
    InstanceStatus, LogEvent,
};
use prometheus_identity::svid::bound_spiffe_uri;
use prometheus_identity::tokens::{
    decision_receipt_message, holder_challenge_message, verifier_challenge_message,
};
use prometheus_identity::wimse::{bound_wimse_uri, content_digest_sha256};
use prometheus_identity::Presentation;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn fixture_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 8, 19, 7, 51, 0).unwrap()
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("crates/prometheus-testkit/vectors/v1")
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("crates/prometheus-testkit/fixtures/v1-data")
}

fn generate() -> bool {
    std::env::var("GENERATE_GOLDEN").ok().as_deref() == Some("1")
}

fn assert_golden(name: &str, bytes: &[u8]) {
    let path = vectors_dir().join(name);
    if generate() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create golden vector directory");
        }
        fs::write(&path, bytes).unwrap_or_else(|error| panic!("write {name}: {error}"));
        return;
    }
    let expected = fs::read(&path).unwrap_or_else(|error| {
        panic!("missing golden vector {name} ({error}); rerun with GENERATE_GOLDEN=1")
    });
    assert_eq!(
        expected, bytes,
        "golden vector {name} drifted from the 2c7d7ff baseline"
    );
}

fn assert_golden_text(name: &str, text: &str) {
    assert_golden(name, text.as_bytes());
}

fn fixed_agent_type() -> AgentType {
    AgentType {
        id: "01agenttype000000000000000".to_string(),
        owner: "laboratory".to_string(),
        allowed_intents: vec!["read".to_string(), "read/limited".to_string()],
        authorization_limit: "payments".to_string(),
        max_delegation_depth: 3,
        crypto_profile: "lab-ml-dsa-65-hybrid-biscuit-ed25519".to_string(),
        lifetime_seconds: 3600,
        issuer_public_key_hex: "issuer-public".to_string(),
        issuer_signature_hex: String::new(),
        issuer_signatures: Vec::new(),
    }
}

fn fixed_instance() -> Instance {
    Instance {
        id: "01instance0000000000000000".to_string(),
        agent_type_id: "01agenttype000000000000000".to_string(),
        owner: "laboratory".to_string(),
        born: fixture_time(),
        expires: fixture_time() + chrono::Duration::seconds(3600),
        holder_public_key: "holder-public".to_string(),
        status: InstanceStatus::Live,
        parent_instance_id: None,
        attributes: BTreeMap::new(),
        issuer_public_key_hex: "issuer-public".to_string(),
        issuer_signature_hex: String::new(),
        issuer_signatures: Vec::new(),
    }
}

fn fixed_capability() -> Capability {
    Capability {
        id: "01capability00000000000000".to_string(),
        instance_id: "01instance0000000000000000".to_string(),
        on_behalf_of: "autonomous".to_string(),
        intent: "read".to_string(),
        audience: "payments".to_string(),
        caveats: BTreeMap::new(),
        issued: fixture_time(),
        expires: fixture_time() + chrono::Duration::seconds(3600),
        revoke_identifier: "revoke-one".to_string(),
        biscuit: "biscuit-bytes".to_string(),
        issuer_public_key_hex: "issuer-public".to_string(),
        issuer_signature_hex: String::new(),
        issuer_signatures: Vec::new(),
    }
}

fn fixed_chain() -> Chain {
    Chain {
        capability_id: "01capability00000000000000".to_string(),
        parent_capability_id: None,
        hop_index: 0,
        attenuated_by: "issuer".to_string(),
        revoke_from_here: false,
        issuer_public_key_hex: "issuer-public".to_string(),
        issuer_signature_hex: String::new(),
        issuer_signatures: Vec::new(),
    }
}

fn log_event(
    operation: &str,
    threshold_n: u32,
    note: Option<&str>,
    killed_instance_ids: Vec<String>,
    killed_capability_ids: Vec<String>,
) -> LogEvent {
    LogEvent {
        operation: operation.to_string(),
        timestamp: fixture_time(),
        capability_id: Some("01capability00000000000000".to_string()),
        parent_capability_id: None,
        instance_id: Some("01instance0000000000000000".to_string()),
        revoke_identifier: None,
        intent: Some("read".to_string()),
        audience: Some("payments".to_string()),
        note: note.map(str::to_string),
        result: None,
        challenge_nonce: None,
        challenge_expires: None,
        on_behalf_of: Some("autonomous".to_string()),
        killed_instance_ids,
        killed_capability_ids,
        previous_line_hash: prometheus_identity::log_chain::EMPTY_PREVIOUS_LINE_HASH.to_string(),
        line_hash: "b".repeat(64),
        issuer_public_key_hex: "issuer-public".to_string(),
        issuer_signature_hex: "sig".to_string(),
        threshold_n,
        issuer_signatures: Vec::new(),
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create fixture directory");
    for entry in fs::read_dir(from).expect("read source directory") {
        let entry = entry.expect("read directory entry");
        let dest = to.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_dir(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).expect("copy fixture file");
        }
    }
}

#[test]
fn v1_signed_concatenations_match_committed_golden_vectors() {
    let agent_type = fixed_agent_type();
    let instance = fixed_instance();
    let capability = fixed_capability();
    let chain = fixed_chain();
    assert_golden_text(
        "agent-type.txt",
        &agent_type_issuer_signature_message(&agent_type),
    );
    assert_golden_text(
        "instance.txt",
        &instance_issuer_signature_message(&instance),
    );
    assert_golden_text(
        "capability.txt",
        &capability_issuer_signature_message(&capability),
    );
    assert_golden_text("chain.txt", &chain_issuer_signature_message(&chain));

    let mut log_line = log_event("init", 1, Some("init"), Vec::new(), Vec::new());
    log_line.capability_id = None;
    log_line.instance_id = None;
    log_line.intent = None;
    log_line.audience = None;
    log_line.on_behalf_of = None;
    assert_golden_text(
        "log-line.txt",
        &issuance_log_line_issuer_signature_message(&log_line),
    );

    let presented = fixture_time();
    let expires = fixture_time() + chrono::Duration::seconds(60);
    assert_golden_text(
        "presentation.txt",
        &presentation_message(
            "01instance0000000000000000",
            "01agenttype000000000000000",
            "01capability00000000000000",
            "autonomous",
            "read",
            "payments",
            "holder-public",
            "issuer-public",
            presented,
            expires,
            "",
            &[],
            &[],
        ),
    );
    assert_golden_text(
        "presentation-with-envelope.txt",
        &presentation_message(
            "01instance0000000000000000",
            "01agenttype000000000000000",
            "01capability00000000000000",
            "autonomous",
            "read",
            "payments",
            "holder-public",
            "issuer-public",
            presented,
            expires,
            "envelope-public",
            &[],
            &[],
        ),
    );
    assert_golden_text(
        "presentation-with-ancestors.txt",
        &presentation_message(
            "01instance-child0000000000",
            "01agenttype000000000000000",
            "01capability-child00000000",
            "autonomous",
            "read",
            "payments",
            "holder-public",
            "issuer-public",
            presented,
            expires,
            "envelope-public",
            &["01instance0000000000000000".to_string()],
            &["01capability00000000000000".to_string()],
        ),
    );
    assert_golden_text(
        "receipt.txt",
        &decision_receipt_message(
            "01instance0000000000000000",
            "01capability00000000000000",
            "read",
            "payments",
            "autonomous",
            "allowed",
            "",
            "nonce-one",
            presented,
            "{\"operation\":\"check\"}",
            &[],
            &[],
        ),
    );
    assert_golden_text(
        "receipt-with-ancestors.txt",
        &decision_receipt_message(
            "01instance-child0000000000",
            "01capability-child00000000",
            "read",
            "payments",
            "autonomous",
            "allowed",
            "",
            "nonce-one",
            presented,
            "{\"operation\":\"check\"}",
            &["01instance0000000000000000".to_string()],
            &["01capability00000000000000".to_string()],
        ),
    );
    assert_golden_text(
        "tree-head.txt",
        &signed_tree_head_message(&"c".repeat(64), 3, presented, "issuer-public"),
    );
    assert_golden_text(
        "holder-challenge.txt",
        &holder_challenge_message(
            "nonce-one",
            "01instance0000000000000000",
            presented,
            expires,
        ),
    );
    assert_golden_text(
        "verifier-challenge.txt",
        &verifier_challenge_message("nonce-one"),
    );
}

#[test]
fn v1_line_hash_content_matches_committed_golden_vectors() {
    let historical = log_event("birth_write", 1, None, Vec::new(), Vec::new());
    assert_golden_text(
        "line-hash-content-historical.json",
        &line_hash_content(&historical).expect("hash historical line"),
    );
    let mut with_threshold = log_event(
        "issuer_threshold",
        2,
        Some("Raised threshold_n to 2."),
        Vec::new(),
        Vec::new(),
    );
    with_threshold.capability_id = None;
    with_threshold.instance_id = None;
    with_threshold.intent = None;
    with_threshold.audience = None;
    with_threshold.on_behalf_of = None;
    assert_golden_text(
        "line-hash-content-threshold.json",
        &line_hash_content(&with_threshold).expect("hash threshold line"),
    );
    let cascade = log_event(
        "kill_instance",
        1,
        Some("cascade"),
        vec!["01instance0000000000000000".to_string()],
        vec!["01capability00000000000000".to_string()],
    );
    assert_golden_text(
        "line-hash-content-cascade.json",
        &line_hash_content(&cascade).expect("hash cascade line"),
    );
    let historical_hash = sha256_hexadecimal(
        line_hash_content(&historical)
            .expect("hash historical line")
            .as_bytes(),
    );
    assert_golden_text("line-hash-historical.txt", &historical_hash);
}

#[test]
fn v1_merkle_roots_and_proofs_match_committed_golden_vectors() {
    let leaves: Vec<String> = (1..=9)
        .map(|index| sha256_hexadecimal(index.to_string().as_bytes()))
        .collect();
    let mut roots = Vec::new();
    let mut proofs = Vec::new();
    for count in 1..=9 {
        let slice = &leaves[..count];
        let root = merkle_root_from_line_hashes(slice).expect("merkle root");
        roots.push(serde_json::json!({
            "leaf_count": root.leaf_count,
            "root": root.root,
        }));
        let proof = prove_inclusion(slice, &slice[0]).expect("inclusion proof");
        proofs.push(serde_json::json!({
            "leaf_count": count,
            "line_hash": proof.line_hash,
            "leaf_index": proof.leaf_index,
            "sibling_hashes": proof.sibling_hashes,
            "root": proof.root,
        }));
    }
    assert_golden_text(
        "merkle-roots.json",
        &serde_json::to_string_pretty(&roots).expect("serialize merkle roots"),
    );
    assert_golden_text(
        "merkle-proofs.json",
        &serde_json::to_string_pretty(&proofs).expect("serialize merkle proofs"),
    );
}

#[test]
fn v1_rfc3339_seconds_match_committed_golden_vectors() {
    use chrono::SecondsFormat;
    let instants = [
        Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(2024, 2, 29, 12, 0, 0).unwrap(),
        Utc.with_ymd_and_hms(9999, 12, 31, 23, 59, 59).unwrap(),
    ];
    let lines: Vec<String> = instants
        .into_iter()
        .map(|instant| instant.to_rfc3339_opts(SecondsFormat::Secs, true))
        .collect();
    assert_golden_text("rfc3339.txt", &format!("{}\n", lines.join("\n")));
}

#[test]
fn v1_well_known_documents_match_committed_golden_vectors() {
    assert_golden_text(
        "well-known-loopback.json",
        &laboratory_well_known_check_document(&HostMode::issuing_loopback()),
    );
    assert_golden_text(
        "well-known-public.json",
        &laboratory_well_known_check_document(&HostMode::check_only_public()),
    );
}

#[test]
fn v1_presentation_document_bytes_match_committed_golden_vectors() {
    let presentation = Presentation {
        instance_id: "01instance0000000000000000".to_string(),
        agent_type_id: "01agenttype000000000000000".to_string(),
        capability_id: "01capability00000000000000".to_string(),
        ancestor_instance_ids: Vec::new(),
        ancestor_capability_ids: Vec::new(),
        on_behalf_of: "autonomous".to_string(),
        intent: "read".to_string(),
        audience: "payments".to_string(),
        holder_public_key: "holder-public".to_string(),
        issuer_public_key_hex: "issuer-public".to_string(),
        laboratory_envelope_public_key_hex: "envelope-public".to_string(),
        presented_at: fixture_time(),
        expires_at: fixture_time() + chrono::Duration::seconds(60),
        signature_hex: "sig".to_string(),
        issuer_signatures: Vec::new(),
    };
    let pretty = serde_json::to_string_pretty(&presentation).expect("pretty presentation");
    let document = format!("{pretty}\n");
    assert_golden_text("presentation-document.json", &document);
    assert_golden_text("svid-uri.txt", &bound_spiffe_uri(document.as_bytes()));
    assert_golden_text("wit-sub.txt", &bound_wimse_uri(document.as_bytes()));
    assert_golden_text(
        "content-digest.txt",
        &content_digest_sha256(document.as_bytes()),
    );
}

#[test]
fn v1_data_directory_fixture_opens_and_verifies() {
    let dest = fixture_dir();
    if generate() {
        let directory = tempfile::tempdir().expect("create a temporary data directory");
        let kernel = Kernel::open(directory.path());
        kernel
            .initialize()
            .expect("initialize the v1 fixture issuer");
        if dest.exists() {
            fs::remove_dir_all(&dest).expect("clear previous v1 fixture");
        }
        copy_dir(directory.path(), &dest);
    }
    assert!(
        dest.join("issuer.json").exists(),
        "missing v1 data fixture at {}; rerun with GENERATE_GOLDEN=1",
        dest.display()
    );
    let kernel = Kernel::open(&dest);
    kernel
        .store()
        .verify_log_chain()
        .expect("the committed v1 data directory must still verify");
    let issuer = kernel
        .store()
        .load_issuer()
        .expect("the committed v1 data directory must still load");
    assert!(
        !issuer.current_public_key_hex().is_empty(),
        "the fixture issuer must have a current public key"
    );
}
