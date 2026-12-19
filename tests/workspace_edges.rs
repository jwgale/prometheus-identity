//! Workspace acyclic dependency edges from docs/WORKSPACE-CONTRACTS.md §5.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

fn allowed_normal() -> BTreeMap<&'static str, BTreeSet<&'static str>> {
    let mut map = BTreeMap::new();
    map.insert("prometheus-core", BTreeSet::new());
    map.insert("prometheus-crypto", BTreeSet::from(["prometheus-core"]));
    map.insert("prometheus-wire", BTreeSet::from(["prometheus-core"]));
    map.insert(
        "prometheus-capability",
        BTreeSet::from(["prometheus-core", "prometheus-crypto", "prometheus-wire"]),
    );
    map.insert(
        "prometheus-wraps",
        BTreeSet::from(["prometheus-core", "prometheus-crypto", "prometheus-wire"]),
    );
    map.insert(
        "prometheus-store",
        BTreeSet::from(["prometheus-core", "prometheus-crypto", "prometheus-wire"]),
    );
    map.insert(
        "prometheus-verifier",
        BTreeSet::from([
            "prometheus-core",
            "prometheus-crypto",
            "prometheus-wire",
            "prometheus-wraps",
            "prometheus-capability",
        ]),
    );
    map.insert(
        "prometheus-kernel",
        BTreeSet::from([
            "prometheus-core",
            "prometheus-crypto",
            "prometheus-wire",
            "prometheus-capability",
            "prometheus-wraps",
            "prometheus-store",
            "prometheus-verifier",
        ]),
    );
    map.insert(
        "prometheus-sdk",
        BTreeSet::from([
            "prometheus-core",
            "prometheus-crypto",
            "prometheus-wire",
            "prometheus-wraps",
            "prometheus-capability",
            "prometheus-verifier",
        ]),
    );
    map.insert(
        "prometheus-net",
        BTreeSet::from([
            "prometheus-core",
            "prometheus-crypto",
            "prometheus-wire",
            "prometheus-verifier",
            "prometheus-kernel",
            "prometheus-sdk",
        ]),
    );
    map.insert(
        "prometheus-cli",
        BTreeSet::from([
            "prometheus-core",
            "prometheus-crypto",
            "prometheus-wire",
            "prometheus-capability",
            "prometheus-wraps",
            "prometheus-store",
            "prometheus-verifier",
            "prometheus-kernel",
            "prometheus-sdk",
            "prometheus-net",
        ]),
    );
    map.insert(
        "prometheus_identity",
        BTreeSet::from([
            "prometheus-core",
            "prometheus-crypto",
            "prometheus-wire",
            "prometheus-capability",
            "prometheus-wraps",
            "prometheus-store",
            "prometheus-verifier",
            "prometheus-kernel",
            "prometheus-sdk",
            "prometheus-net",
            "prometheus-cli",
        ]),
    );
    map.insert(
        "prometheus-testkit",
        BTreeSet::from([
            "prometheus-core",
            "prometheus-crypto",
            "prometheus-wire",
            "prometheus-capability",
            "prometheus-wraps",
            "prometheus-store",
            "prometheus-verifier",
            "prometheus-kernel",
        ]),
    );
    map
}

fn allowed_dev() -> BTreeMap<&'static str, BTreeSet<&'static str>> {
    let mut map = BTreeMap::new();
    map.insert("prometheus-wire", BTreeSet::from(["prometheus-crypto"]));
    map.insert(
        "prometheus-sdk",
        BTreeSet::from(["prometheus-kernel", "prometheus-testkit"]),
    );
    map.insert("prometheus-net", BTreeSet::from(["prometheus-testkit"]));
    map.insert("prometheus-cli", BTreeSet::from(["prometheus-testkit"]));
    map.insert(
        "prometheus_identity",
        BTreeSet::from(["prometheus-testkit"]),
    );
    map
}

fn workspace_crate_names() -> BTreeSet<String> {
    allowed_normal()
        .keys()
        .map(|name| (*name).to_string())
        .collect()
}

fn cargo_metadata() -> serde_json::Value {
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse cargo metadata")
}

fn dependency_kind(dep: &serde_json::Value) -> &str {
    match dep["kind"].as_str() {
        None | Some("") => "normal",
        Some(kind) => kind,
    }
}

fn named_workspace_deps(deps: &[serde_json::Value], kind: &str) -> BTreeSet<String> {
    let workspace = workspace_crate_names();
    deps.iter()
        .filter(|dep| dependency_kind(dep) == kind)
        .filter_map(|dep| dep["name"].as_str().map(str::to_string))
        .filter(|name| workspace.contains(name))
        .collect()
}

#[test]
fn workspace_dependency_edges_match_the_contract() {
    let metadata = cargo_metadata();
    let allowed_normal = allowed_normal();
    let allowed_dev = allowed_dev();
    let mut seen = BTreeSet::new();
    for package in metadata["packages"].as_array().expect("packages") {
        let name = package["name"].as_str().expect("package name");
        if !allowed_normal.contains_key(name) {
            continue;
        }
        seen.insert(name.to_string());
        let deps = package["dependencies"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let normal = named_workspace_deps(&deps, "normal");
        let allowed = allowed_normal.get(name).cloned().unwrap_or_default();
        let allowed: BTreeSet<String> = allowed.into_iter().map(str::to_string).collect();
        let extra: Vec<_> = normal.difference(&allowed).cloned().collect();
        assert!(
            extra.is_empty(),
            "{name} has undeclared workspace dependencies {extra:?}; allowed {allowed:?}"
        );
        let missing: Vec<_> = allowed.difference(&normal).cloned().collect();
        assert!(
            missing.is_empty(),
            "{name} is missing declared workspace dependencies {missing:?}"
        );
        let dev = named_workspace_deps(&deps, "dev");
        let allowed_dev_set = allowed_dev
            .get(name)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(str::to_string)
            .collect();
        let extra_dev: Vec<_> = dev.difference(&allowed_dev_set).cloned().collect();
        assert!(
            extra_dev.is_empty(),
            "{name} has undeclared workspace dev-dependencies {extra_dev:?}"
        );
    }
    let expected: BTreeSet<String> = allowed_normal
        .keys()
        .map(|name| (*name).to_string())
        .collect();
    assert_eq!(
        seen, expected,
        "every contracted crate must appear in cargo metadata"
    );
}

#[test]
fn prometheus_core_stays_no_std_and_has_no_workspace_crate_deps() {
    let lib = include_str!("../crates/prometheus-core/src/lib.rs");
    assert!(
        lib.contains("#![cfg_attr(not(feature = \"std\"), no_std)]"),
        "prometheus-core must compile without std"
    );
    assert!(
        lib.contains("extern crate alloc"),
        "prometheus-core must use alloc"
    );
    let manifest = include_str!("../crates/prometheus-core/Cargo.toml");
    let dependencies = manifest.split("[dependencies]").nth(1).unwrap_or(manifest);
    assert!(
        !dependencies.contains("prometheus-"),
        "prometheus-core must not depend on a higher workspace crate"
    );
}

#[test]
fn baseline_test_count_file_is_present_and_at_least_phase_0a() {
    let raw = include_str!("BASELINE_TEST_COUNT").trim();
    let count: usize = raw.parse().expect("BASELINE_TEST_COUNT must be an integer");
    assert!(
        count >= 604,
        "the committed baseline must not drop below the 2c7d7ff Phase 0a count of 604; found {count}"
    );
}
