//! Round 2, Leg B — Rust parity for the Ed25519-break verification.
//!
//! The seven artifacts in tests/fixtures/r2 were produced by the
//! Python reference implementation (spif-py/tests/gen_r2_artifacts.py)
//! under the round-1/round-2 threat model (Ed25519 assumed broken,
//! ML-DSA-65 sound). The Python verdict table over these exact bytes
//! is asserted in spif-py/tests/test_ed25519_break_round2.py
//! (TestParityVerdictTable); this test asserts the Rust trust layer
//! returns the SAME trust_status for every artifact in both gate
//! modes.
//!
//! Expected table (Python-observed; §7.10 update, v1.5 — genuine
//! unbound-construction artifacts and the splice are capped at
//! UNBOUND unpinned in both modes; the Python parity class asserts
//! the same verdicts over the same bytes):
//!   genuine     classical UNBOUND      require_pq UNBOUND
//!   forged      classical UNBOUND      require_pq INVALID
//!   downgraded  classical VALID        require_pq VALID
//!   swapped     classical INVALID      require_pq INVALID
//!   pq_only     classical UNVERIFIABLE require_pq VALID
//!   splice      classical UNBOUND      require_pq UNBOUND (unpinned)
//!   multisig    classical UNBOUND      require_pq UNBOUND

use spif_rust::reader::SPIFReader;
use spif_rust::trust::*;
use std::path::PathBuf;

fn artifact(rel: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/r2")
        .join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn classical() -> VerifyOptions {
    // Round-3: the classical gate, requested explicitly — since the
    // PQ hardening, VerifyOptions::default() is the PQ-required
    // policy (this helper's old body), which is no longer the
    // classical column of the parity table.
    VerifyOptions {
        require_pq: false,
        classical: true,
        ..VerifyOptions::default()
    }
}

fn require_pq() -> VerifyOptions {
    VerifyOptions {
        require_pq: true,
        ..VerifyOptions::default()
    }
}

fn verdicts(name: &str) -> (String, String) {
    let data = artifact(name);
    (
        verify_artifact(&data, &classical()).trust_status,
        verify_artifact(&data, &require_pq()).trust_status,
    )
}

#[test]
fn parity_genuine_hybrid_valid_both_modes() {
    // §7.10: genuine but unbound and unpinned — capped UNBOUND.
    assert_eq!(
        verdicts("genuine.spif"),
        (TRUST_UNBOUND.to_string(), TRUST_UNBOUND.to_string())
    );
}

#[test]
fn parity_forged_hybrid_holds_under_require_pq() {
    // Round 1 Leg 1/2: the transplant forgery is INVALID under
    // require_pq and (the classical exposure) verifies classically —
    // §7.10 caps that classical verdict at UNBOUND.
    assert_eq!(
        verdicts("forged.spif"),
        (TRUST_UNBOUND.to_string(), TRUST_INVALID.to_string())
    );
}

#[test]
fn parity_downgrade_accepted_under_require_pq() {
    // Round 1 Leg 3: require_pq does not stop downgrade — the
    // exposure reproduces identically in Rust.
    // Round-3 update: the Rust gate has no tri-state, so under the
    // hardening a classical-only entry under require_pq is
    // UNVERIFIABLE (the Python tri-state keeps the §7.9.2 carve-out
    // and still reports VALID there — the documented asymmetry).
    // The downgrade is still not INVALID, and the classical column
    // still accepts it outright.
    assert_eq!(
        verdicts("downgraded.spif"),
        (TRUST_VALID.to_string(), TRUST_UNVERIFIABLE.to_string())
    );
}

#[test]
fn parity_swapped_components_invalid_both_modes() {
    // Round 1 Leg 4 shape: hybrid label, components swapped.
    assert_eq!(
        verdicts("swapped.spif"),
        (TRUST_INVALID.to_string(), TRUST_INVALID.to_string())
    );
}

#[test]
fn parity_pq_only_artifact() {
    // Round 1 Leg 5: invisible classically, VALID under require_pq.
    assert_eq!(
        verdicts("pq_only.spif"),
        (TRUST_UNVERIFIABLE.to_string(), TRUST_VALID.to_string())
    );
}

#[test]
fn parity_splice_unpinned_valid_both_modes() {
    // Round 2 Leg A: unpinned, the cross-key splice verifies
    // cryptographically in both gate modes — the exposure the signer
    // pins close (the pinned verdicts are asserted in
    // pq_hardening.rs). §7.10 caps the trust verdict at UNBOUND.
    assert_eq!(
        verdicts("splice.spif"),
        (TRUST_UNBOUND.to_string(), TRUST_UNBOUND.to_string())
    );
}

#[test]
fn parity_multisig_valid_both_modes() {
    // §7.10: genuine unbound entries, unpinned — capped UNBOUND.
    assert_eq!(
        verdicts("multisig.spif"),
        (TRUST_UNBOUND.to_string(), TRUST_UNBOUND.to_string())
    );
}

#[test]
fn reader_surface_has_no_pq_gate() {
    // Surface difference (not a verdict difference): the Rust
    // reader's verify_signature supports only plain ed25519 entries
    // and errors on a hybrid artifact, where the Python reader has
    // gate modes. PQ verification in Rust lives only in the trust
    // layer exercised above.
    let data = artifact("genuine.spif");
    let reader = SPIFReader::new();
    let result = reader.verify_signature(&data);
    assert!(result.is_err(), "expected unsupported-algorithm error, got {result:?}");
}
