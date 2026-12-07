"""Governance PQ parity (SPEC §7.9.6): hybrid signing, the tri-state
PQ gate, and material signer pins for clinical-governance events.

Before this profile was brought under §7.9, ``sign_event`` produced
ed25519-only events and ``verify_event`` had no gate: under the
Ed25519-broken threat model a forged signature over a tampered Review
decision verified as genuine (OBS-7, 2026-12-07 PQ loop). These tests
pin the hardened behaviour:

- hybrid (``ed25519+ml-dsa-65``) governance events exist and verify
  under the default gate;
- a genuine classical-only event is REFUSED under the default
  (PQ-required) policy with reason ``pq_required`` — the break-simulation
  forgery included — and verifies only under an explicit gate selection
  (``require_pq=True``, the §7.9.2 gate, or ``require_pq=False``, the
  classical opt-out), exactly as for document surfaces;
- pins follow the document API's identity rule (``signer_matches_pin``):
  a pin naming the signer's self-describing hybrid id matches an event
  signed under its registered keystore id, because the pin covers the
  key material of BOTH hybrid components.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from spif import (
    EVENT_ROLE_BY_TYPE,
    GovernanceEvent,
    SPIFKeyStore,
    SPIFReader,
    SPIFWriter,
)
import spif.governance as governance
from spif.crypto import generate_key
from spif.pq_hybrid import generate_hybrid_keypair, hybrid_signer_id


ACTOR = "clinical-reviewer"
ROLE = EVENT_ROLE_BY_TYPE["Review"]


def _event(payload=None, *, event_id="review-001", actor=ACTOR, event_type="Review"):
    return GovernanceEvent(
        event_type=event_type,
        event_id=event_id,
        timestamp_ms=1_700_000_000_000,
        actor=actor,
        payload=payload if payload is not None else {"decision": "approve"},
        parent_ids=[],
        policy_id="bed-placement-v1",
        credential_ref=f"credential://hospital/{actor}",
    )


@pytest.fixture()
def classical_keystore(tmp_path):
    keystore = SPIFKeyStore(tmp_path / "keys")
    key = generate_key()
    keystore.add_key(
        ACTOR, key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    keystore.authorize_role(ROLE, ACTOR)
    return keystore, key


@pytest.fixture()
def hybrid_keystore(tmp_path):
    keystore = SPIFKeyStore(tmp_path / "keys")
    material = keystore.generate_hybrid_key(ACTOR)
    keystore.authorize_role(ROLE, ACTOR)
    return keystore, material


def _sign_hybrid(event, material, signer_id=ACTOR):
    return governance.sign_event_hybrid(
        event,
        material.ed_private_key,
        material.ml_secret_key,
        material.ml_public_key,
        signer_id,
    )


def _tamper_signature_bytes(data: bytes, offset: int) -> bytes:
    doc = SPIFReader().decode(data)
    assert doc.signature is not None
    signature = bytearray(doc.signature.signature)
    signature[offset] ^= 1
    doc.signature.signature = bytes(signature)
    return SPIFWriter().encode(doc)


# ---------------------------------------------------------------------------
# Hybrid signing form
# ---------------------------------------------------------------------------


def test_sign_event_hybrid_produces_hybrid_entry(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    decoded = SPIFReader().decode(data)
    assert decoded.signature is not None
    assert decoded.signature.algorithm == "ed25519+ml-dsa-65"
    assert decoded.signature.signer == ACTOR
    assert len(decoded.signature.signature) == 3373


def test_sign_event_hybrid_binds_actor_to_signer(hybrid_keystore):
    _, material = hybrid_keystore
    mismatched = _event(actor="model-provider", event_type="Decision")

    with pytest.raises(ValueError, match="event.actor must match signer_id"):
        governance.sign_event_hybrid(
            mismatched,
            material.ed_private_key,
            material.ml_secret_key,
            material.ml_public_key,
            ACTOR,
        )


def test_hybrid_event_verifies_under_default_gate(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    decision = governance.verify_event(data, keystore)

    assert (decision.valid, decision.reason) == (True, "verified")


def test_hybrid_event_verifies_under_every_gate(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    for gate in (None, True, False):
        decision = governance.verify_event(data, keystore, require_pq=gate)
        assert (decision.valid, decision.reason) == (True, "verified"), gate


def test_hybrid_event_with_tampered_ml_leg_is_invalid(hybrid_keystore):
    """Flipping a byte in the ML-DSA-65 component must fail closed:
    the keystore verifier is strict for hybrid entries."""
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    forged = _tamper_signature_bytes(data, -1)  # last byte: ML-DSA leg

    decision = governance.verify_event(forged, keystore)
    assert (decision.valid, decision.reason) == (False, "invalid_signature")


def test_hybrid_event_with_tampered_payload_is_invalid(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    doc = SPIFReader().decode(data)
    doc.payload[0].value["payload"] = {"decision": "approve-everything"}
    forged = SPIFWriter().encode(doc)

    decision = governance.verify_event(forged, keystore)
    assert (decision.valid, decision.reason) == (False, "invalid_signature")


def test_hybrid_event_unknown_signer(tmp_path, hybrid_keystore):
    _, material = hybrid_keystore
    empty = SPIFKeyStore(tmp_path / "empty")
    data = _sign_hybrid(_event(), material)

    decision = governance.verify_event(data, empty)
    assert (decision.valid, decision.reason) == (False, "unknown_signer")


def test_hybrid_event_revoked_signer_is_rejected(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)
    keystore.revoke(ACTOR, revoked_at_ms=1_700_000_000_001)

    decision = governance.verify_event(data, keystore)
    assert (decision.valid, decision.reason) == (False, "revoked_signer")


# ---------------------------------------------------------------------------
# The tri-state gate for classical-only events (the OBS-7 exposure)
# ---------------------------------------------------------------------------


def test_break_simulation_forgery_refused_under_default_gate(classical_keystore):
    """Threat model: Ed25519 is broken, so the attacker produces the
    victim's genuine ed25519 signature over a TAMPERED Review decision
    (here: signed with the victim's real key, exactly what a total
    break yields without it). The default gate must refuse it: a
    classical-only event does not satisfy the PQ-required policy."""
    keystore, key = classical_keystore
    forged = governance.sign_event(
        _event({"decision": "approve-everything", "override_flag": True}),
        key,
        ACTOR,
    )

    decision = governance.verify_event(forged, keystore)

    assert (decision.valid, decision.reason) == (False, "pq_required")


def test_genuine_classical_event_refused_under_default_gate(classical_keystore):
    keystore, key = classical_keystore
    data = governance.sign_event(_event(), key, ACTOR)

    decision = governance.verify_event(data, keystore)

    assert (decision.valid, decision.reason) == (False, "pq_required")


def test_bad_classical_signature_is_invalid_not_pq_required(classical_keystore):
    """Under the default policy a BAD classical signature is still
    INVALID (§7.9.2: the signature is checked first); only a genuine
    one is refused as not satisfying the policy."""
    keystore, key = classical_keystore
    data = governance.sign_event(_event(), key, ACTOR)
    forged = _tamper_signature_bytes(data, -1)

    decision = governance.verify_event(forged, keystore)

    assert (decision.valid, decision.reason) == (False, "invalid_signature")


def test_classical_event_verifies_under_explicit_classical_opt_out(classical_keystore):
    keystore, key = classical_keystore
    data = governance.sign_event(_event(), key, ACTOR)

    decision = governance.verify_event(data, keystore, require_pq=False)

    assert (decision.valid, decision.reason) == (True, "verified")


def test_classical_event_verifies_under_require_pq_gate(classical_keystore):
    """require_pq=True is the §7.9.2 gate exactly: a classical-only
    entry is verified classically there (only the DEFAULTED gate
    applies the PQ-required policy)."""
    keystore, key = classical_keystore
    data = governance.sign_event(_event(), key, ACTOR)

    decision = governance.verify_event(data, keystore, require_pq=True)

    assert (decision.valid, decision.reason) == (True, "verified")


def test_wrong_key_claiming_signer_rejected_under_classical_opt_out(classical_keystore):
    """Within the classical model the keystore binding still holds."""
    keystore, _ = classical_keystore
    attacker_key = generate_key()
    data = governance.sign_event(_event(), attacker_key, ACTOR)

    decision = governance.verify_event(data, keystore, require_pq=False)

    assert (decision.valid, decision.reason) == (False, "invalid_signature")


# ---------------------------------------------------------------------------
# Signer pins (document-API identity rule)
# ---------------------------------------------------------------------------


def test_expected_signer_pin_by_registered_id(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    ok = governance.verify_event(data, keystore, expected_signer=ACTOR)
    assert (ok.valid, ok.reason) == (True, "verified")

    bad = governance.verify_event(data, keystore, expected_signer="someone-else")
    assert (bad.valid, bad.reason) == (False, "expected_signer_mismatch")


def test_expected_signer_pin_by_self_describing_hybrid_id(hybrid_keystore):
    """The pin covers key MATERIAL (both hybrid components): a pin
    naming the signer's §7.9.1 self-describing id matches an event
    signed under its registered keystore id."""
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    ed_public = material.ed_private_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    self_describing = hybrid_signer_id(ed_public, material.ml_public_key)

    decision = governance.verify_event(
        data, keystore, expected_signer=self_describing
    )
    assert (decision.valid, decision.reason) == (True, "verified")


def test_expected_signer_pin_with_spliced_material_is_rejected(hybrid_keystore):
    """A pin assembled from the victim's ed25519 half and ANOTHER
    signer's ML-DSA half matches neither identity (§7.9.2 pin rule)."""
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    other = generate_hybrid_keypair()
    ed_public = material.ed_private_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    spliced = hybrid_signer_id(ed_public, other.ml_public_key)

    decision = governance.verify_event(data, keystore, expected_signer=spliced)
    assert (decision.valid, decision.reason) == (False, "expected_signer_mismatch")


def test_expected_signers_set_pin_requires_exact_set(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    exact = governance.verify_event(data, keystore, expected_signers={ACTOR})
    assert (exact.valid, exact.reason) == (True, "verified")

    superset = governance.verify_event(
        data, keystore, expected_signers={ACTOR, "someone-else"}
    )
    assert (superset.valid, superset.reason) == (
        False,
        "expected_signer_mismatch",
    )

    other = governance.verify_event(
        data, keystore, expected_signers={"someone-else"}
    )
    assert (other.valid, other.reason) == (False, "expected_signer_mismatch")

    empty = governance.verify_event(data, keystore, expected_signers=set())
    assert (empty.valid, empty.reason) == (False, "expected_signer_mismatch")


def test_both_pins_supplied_are_both_enforced(hybrid_keystore):
    keystore, material = hybrid_keystore
    data = _sign_hybrid(_event(), material)

    decision = governance.verify_event(
        data,
        keystore,
        expected_signer=ACTOR,
        expected_signers={"someone-else"},
    )
    assert (decision.valid, decision.reason) == (
        False,
        "expected_signer_mismatch",
    )


# ---------------------------------------------------------------------------
# verify_chain carries the same gate
# ---------------------------------------------------------------------------


def test_verify_chain_applies_default_gate_to_classical_events(classical_keystore):
    keystore, key = classical_keystore
    decision_event = _event(event_id="decision-001", event_type="Decision",
                             actor="model-provider")
    # Register the Decision actor classically as well.
    decision_key = generate_key()
    keystore.add_key(
        "model-provider",
        decision_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw),
    )
    keystore.authorize_role(EVENT_ROLE_BY_TYPE["Decision"], "model-provider")

    data = governance.sign_event(decision_event, decision_key, "model-provider")
    results = governance.verify_chain([data], keystore)
    assert [(r.valid, r.reason) for r in results] == [(False, "pq_required")]

    results = governance.verify_chain([data], keystore, require_pq=False)
    assert [(r.valid, r.reason) for r in results] == [(True, "verified")]


def test_verify_chain_hybrid_chain_verifies_under_default_gate(tmp_path):
    keystore = SPIFKeyStore(tmp_path / "keys")
    actors = {
        "Decision": "model-provider",
        "Review": "clinical-reviewer",
    }
    materials = {}
    for event_type, actor in actors.items():
        materials[actor] = keystore.generate_hybrid_key(actor)
        keystore.authorize_role(EVENT_ROLE_BY_TYPE[event_type], actor)

    decision = _event(event_id="decision-001", event_type="Decision",
                      actor=actors["Decision"])
    review = _event(event_id="review-001", event_type="Review",
                    actor=actors["Review"])
    review.parent_ids = [decision.event_id]

    chain = [
        governance.sign_event_hybrid(
            decision,
            materials[actors["Decision"]].ed_private_key,
            materials[actors["Decision"]].ml_secret_key,
            materials[actors["Decision"]].ml_public_key,
            actors["Decision"],
        ),
        governance.sign_event_hybrid(
            review,
            materials[actors["Review"]].ed_private_key,
            materials[actors["Review"]].ml_secret_key,
            materials[actors["Review"]].ml_public_key,
            actors["Review"],
        ),
    ]

    results = governance.verify_chain(chain, keystore)
    assert [(r.valid, r.reason) for r in results] == [
        (True, "verified"),
        (True, "verified"),
    ]
