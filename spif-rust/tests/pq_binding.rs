//! §7.10 signer binding — Rust acceptance suite (v1.5).
//!
//! Mirrors spif-py/tests/test_signer_binding.py over shared fixtures
//! (spif-py/tests/gen_binding_artifacts.py → tests/fixtures/binding/;
//! the victim keypair is shared across the four artifacts):
//!
//!   bound_genuine    VALID in every gate mode, pinned or not
//!   bound_restapled  INVALID in every gate mode (the signer field's
//!                    ML-DSA half was swapped; the transcript names
//!                    the victim's pairing, so both legs fail)
//!   unbound_genuine  UNBOUND unpinned in every gate mode (the §7.10
//!                    cap), VALID pinned to the victim
//!   splice_unbound   the round-2 threat-model splice: UNBOUND
//!                    unpinned (was VALID before §7.10), INVALID
//!                    pinned to the victim

use spif_rust::reader::SPIFReader;
use spif_rust::trust::*;
use std::path::PathBuf;

fn artifact(rel: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/binding")
        .join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn victim_signer() -> String {
    let doc = SPIFReader::new()
        .read(&artifact("unbound_genuine.spif"))
        .expect("decode unbound_genuine");
    doc.signature.expect("primary signature").signer
}

fn classical() -> VerifyOptions {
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

fn verdict(data: &[u8], opts: &VerifyOptions) -> String {
    verify_artifact(data, opts).trust_status
}

#[test]
fn bound_genuine_valid_all_modes() {
    let data = artifact("bound_genuine.spif");
    assert_eq!(verdict(&data, &VerifyOptions::default()), TRUST_VALID);
    assert_eq!(verdict(&data, &require_pq()), TRUST_VALID);
    assert_eq!(verdict(&data, &classical()), TRUST_VALID);
    let report = verify_artifact(&data, &VerifyOptions::default());
    assert_eq!(report.signature_status, "valid");
}

#[test]
fn bound_restapled_invalid_all_modes() {
    let data = artifact("bound_restapled.spif");
    assert_eq!(verdict(&data, &VerifyOptions::default()), TRUST_INVALID);
    assert_eq!(verdict(&data, &require_pq()), TRUST_INVALID);
    assert_eq!(verdict(&data, &classical()), TRUST_INVALID);
}

#[test]
fn unbound_genuine_capped_all_modes() {
    let data = artifact("unbound_genuine.spif");
    assert_eq!(verdict(&data, &VerifyOptions::default()), TRUST_UNBOUND);
    assert_eq!(verdict(&data, &require_pq()), TRUST_UNBOUND);
    assert_eq!(verdict(&data, &classical()), TRUST_UNBOUND);
    // The cryptography is valid; only the trust status is capped.
    let report = verify_artifact(&data, &VerifyOptions::default());
    assert_eq!(report.signature_status, "valid");
}

#[test]
fn unbound_genuine_pinned_valid() {
    let data = artifact("unbound_genuine.spif");
    let opts = VerifyOptions {
        expected_signer: Some(victim_signer()),
        ..VerifyOptions::default()
    };
    assert_eq!(verdict(&data, &opts), TRUST_VALID);
    let opts = VerifyOptions {
        expected_signers: Some(vec![victim_signer()]),
        ..VerifyOptions::default()
    };
    assert_eq!(verdict(&data, &opts), TRUST_VALID);
}

#[test]
fn splice_unbound_capped_and_pinned_invalid() {
    let data = artifact("splice_unbound.spif");
    assert_eq!(verdict(&data, &VerifyOptions::default()), TRUST_UNBOUND);
    assert_eq!(verdict(&data, &require_pq()), TRUST_UNBOUND);
    assert_eq!(verdict(&data, &classical()), TRUST_UNBOUND);
    let opts = VerifyOptions {
        expected_signer: Some(victim_signer()),
        ..VerifyOptions::default()
    };
    assert_eq!(verdict(&data, &opts), TRUST_INVALID);
}

#[test]
fn assess_bound_and_cap() {
    let bound = artifact("bound_genuine.spif");
    let doc = SPIFReader::new().read(&bound).expect("decode bound");
    let sig = doc.signature.as_ref().expect("primary signature");
    let body = signing_body_of(&bound);
    // Bound entries assess valid with the binding policy on, in both
    // gate modes (components verified over the transcript).
    assert_eq!(
        assess_pq_entry(
            ALG_HYBRID_BOUND, &sig.signer, sig.signature.as_ref(), body,
            None, true, true,
        ),
        PqOutcome::Valid
    );
    assert_eq!(
        assess_pq_entry(
            ALG_HYBRID_BOUND, &sig.signer, sig.signature.as_ref(), body,
            None, false, true,
        ),
        PqOutcome::Valid
    );

    let unbound = artifact("unbound_genuine.spif");
    let doc = SPIFReader::new().read(&unbound).expect("decode unbound");
    let sig = doc.signature.as_ref().expect("primary signature");
    let body = signing_body_of(&unbound);
    // The cap: policy on → Unbound; policy off (statement path) →
    // Valid, the pre-binding verdict.
    assert_eq!(
        assess_pq_entry(
            ALG_HYBRID, &sig.signer, sig.signature.as_ref(), body,
            None, true, true,
        ),
        PqOutcome::Unbound
    );
    assert_eq!(
        assess_pq_entry(
            ALG_HYBRID, &sig.signer, sig.signature.as_ref(), body,
            None, true, false,
        ),
        PqOutcome::Valid
    );
}

#[test]
fn transcript_framing_is_pinned() {
    let ed = vec![0xAAu8; 32];
    let ml = vec![0xBBu8; 1952];
    let body = b"signing body";
    let transcript = bound_signing_transcript(&ed, &ml, body);
    assert_eq!(&transcript[..18], b"SPIF-HYBRID-BIND-1");
    assert_eq!(&transcript[18..50], ed.as_slice());
    assert_eq!(&transcript[50..2002], ml.as_slice());
    assert_eq!(&transcript[2002..], body);
    assert_eq!(transcript.len(), 18 + 32 + 1952 + body.len());
}
