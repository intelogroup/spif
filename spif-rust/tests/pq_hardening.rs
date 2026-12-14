//! PQ hardening tests (2026-12-04) — Rust trust-layer counterparts of
//! spif-py/tests/test_pq_hardening.py, over the round-2 parity
//! fixtures (tests/fixtures/r2, produced by the Python reference
//! implementation under the Ed25519-break threat model):
//!
//!   FIX 1 — signer/algorithm pinning on VerifyOptions.
//!   FIX 2 — PQ required by default: VerifyOptions::default() is the
//!     PQ-required policy (classical-only entries UNVERIFIABLE);
//!     `classical: true` is the explicit opt-out preserving the old
//!     classical gate.
//!   FIX 1b — signer-SET pinning (`expected_signers`): the attested
//!     signer set must equal the pinned set exactly. Exercised over
//!     the splice and multisig fixtures (added to the parity set for
//!     this follow-up); the splice's victim is the genuine fixture's
//!     signer (the splice was built against that keypair's ed25519
//!     half).

use spif_rust::reader::SPIFReader;
use spif_rust::trust::*;
use std::path::PathBuf;

fn artifact(rel: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/r2")
        .join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn signer_of(data: &[u8]) -> String {
    SPIFReader::new()
        .read(data)
        .expect("fixture decodes")
        .signature
        .expect("fixture is signed")
        .signer
}

fn classical() -> VerifyOptions {
    VerifyOptions {
        require_pq: false,
        classical: true,
        ..VerifyOptions::default()
    }
}

// --- FIX 2: default policy ---------------------------------------------------

#[test]
fn default_rejects_forgery() {
    let data = artifact("forged.spif");
    let report = verify_artifact(&data, &VerifyOptions::default());
    assert_eq!(report.trust_status, TRUST_INVALID);
}

#[test]
fn classical_optout_preserves_old_forgery_acceptance() {
    // The opt-out honestly preserves the classical behaviour —
    // including the exposure it carries. §7.10 (v1.5) caps the
    // verdict: the forged ed25519 leg still verifies classically,
    // but the trust status is UNBOUND, never VALID.
    let data = artifact("forged.spif");
    let report = verify_artifact(&data, &classical());
    assert_eq!(report.trust_status, TRUST_UNBOUND);
    assert_eq!(report.signature_status, "valid");
}

#[test]
fn default_makes_classical_only_entry_unverifiable() {
    // The downgraded fixture is a genuine classical (ed25519) entry.
    let data = artifact("downgraded.spif");
    let report = verify_artifact(&data, &VerifyOptions::default());
    assert_eq!(report.trust_status, TRUST_UNVERIFIABLE);
    let report = verify_artifact(&data, &classical());
    assert_eq!(report.trust_status, TRUST_VALID);
}

#[test]
fn default_accepts_genuine_hybrid_and_pq_only() {
    // §7.10 (v1.5): the genuine PQ-only entry still earns VALID;
    // the genuine hybrid is an unpinned unbound construction and is
    // capped at UNBOUND (it was VALID at the Dec-4 landing).
    let genuine = artifact("genuine.spif");
    assert_eq!(
        verify_artifact(&genuine, &VerifyOptions::default()).trust_status,
        TRUST_UNBOUND
    );
    let pq_only = artifact("pq_only.spif");
    assert_eq!(
        verify_artifact(&pq_only, &VerifyOptions::default()).trust_status,
        TRUST_VALID
    );
    assert_eq!(
        verify_artifact(&pq_only, &classical()).trust_status,
        TRUST_UNVERIFIABLE
    );
}

// --- FIX 1: pinning ------------------------------------------------------------

#[test]
fn genuine_hybrid_under_correct_pins_valid() {
    let data = artifact("genuine.spif");
    let opts = VerifyOptions {
        expected_signer: Some(signer_of(&data)),
        expected_algorithm: Some(ALG_HYBRID.to_string()),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_VALID);
}

#[test]
fn genuine_hybrid_under_wrong_signer_pin_invalid() {
    let data = artifact("genuine.spif");
    let other = artifact("pq_only.spif");
    let opts = VerifyOptions {
        expected_signer: Some(signer_of(&other)),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_INVALID);
}

#[test]
fn genuine_hybrid_under_wrong_algorithm_pin_invalid() {
    let data = artifact("genuine.spif");
    let opts = VerifyOptions {
        expected_algorithm: Some(ALG_ML_DSA_65.to_string()),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_INVALID);
}

#[test]
fn downgrade_rejected_under_hybrid_algorithm_pin() {
    let data = artifact("downgraded.spif");
    let opts = VerifyOptions {
        expected_algorithm: Some(ALG_HYBRID.to_string()),
        ..classical()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_INVALID);
}

// --- FIX 1b: signer-SET pinning ------------------------------------------------

fn signers_of(data: &[u8]) -> Vec<String> {
    SPIFReader::new()
        .read(data)
        .expect("fixture decodes")
        .signatures
        .iter()
        .map(|s| s.signer.clone())
        .collect()
}

#[test]
fn set_pin_genuine_single_exact_valid() {
    let data = artifact("genuine.spif");
    let opts = VerifyOptions {
        expected_signers: Some(vec![signer_of(&data)]),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_VALID);
}

#[test]
fn set_pin_genuine_single_superset_invalid() {
    let data = artifact("genuine.spif");
    let other = artifact("pq_only.spif");
    let opts = VerifyOptions {
        expected_signers: Some(vec![signer_of(&data), signer_of(&other)]),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_INVALID);
}

#[test]
fn set_pin_splice_rejected_under_victim_set() {
    let splice = artifact("splice.spif");
    // Control, updated for §7.10 (v1.5): unpinned, the splice still
    // verifies cryptographically, but the construction change now
    // caps it at UNBOUND; the set pin still rejects it outright.
    assert_eq!(
        verify_artifact(&splice, &VerifyOptions::default()).trust_status,
        TRUST_UNBOUND
    );
    let genuine = artifact("genuine.spif");
    let opts = VerifyOptions {
        expected_signers: Some(vec![signer_of(&genuine)]),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&splice, &opts).trust_status, TRUST_INVALID);
}

#[test]
fn set_pin_multisig_exact_valid() {
    let data = artifact("multisig.spif");
    let opts = VerifyOptions {
        expected_signers: Some(signers_of(&data)),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_VALID);
}

#[test]
fn set_pin_multisig_subset_invalid() {
    let data = artifact("multisig.spif");
    let signers = signers_of(&data);
    assert_eq!(signers.len(), 2);
    let opts = VerifyOptions {
        expected_signers: Some(vec![signers[0].clone()]),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_INVALID);
}

#[test]
fn set_pin_multisig_superset_invalid() {
    let data = artifact("multisig.spif");
    let mut pins = signers_of(&data);
    pins.push(signer_of(&artifact("genuine.spif")));
    let opts = VerifyOptions {
        expected_signers: Some(pins),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_INVALID);
}

#[test]
fn both_signer_pins_enforced_together() {
    // Singular pin satisfied, set pin not: fail closed.
    let data = artifact("genuine.spif");
    let other = artifact("pq_only.spif");
    let opts = VerifyOptions {
        expected_signer: Some(signer_of(&data)),
        expected_signers: Some(vec![signer_of(&other)]),
        ..VerifyOptions::default()
    };
    assert_eq!(verify_artifact(&data, &opts).trust_status, TRUST_INVALID);
}
