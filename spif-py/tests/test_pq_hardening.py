"""
PQ hardening tests (2026-12-04) — the fixes forced by the Ed25519-break
deep-verification rounds 1 and 2 (evidence:
goals/scoped-adversarial-learning-loops/hidden_files/evidence/
2026-12-04-ed25519-break{,-round2}/spif/RESULTS.md).

Threat model (unchanged): Ed25519 fully broken, ML-DSA-65 sound.

  FIX 1 — signer/algorithm pinning: closes the round-2 cross-key
     splice (which verified on EVERY surface unpinned) and the
     round-1 downgrade, via consumer pins — not a construction change.
  FIX 2 — PQ required by default: the tri-state gate. No mode argument
     (None) = the PQ-required policy (PQ entries gated require_pq;
     classical-only entries UNVERIFIABLE). Explicit require_pq=True
     keeps the legacy §7.9.2 gate exactly; explicit require_pq=False
     is the classical opt-out, exactly as before.
  FIX 3 — PQ-only writer: sign_document_pq_only, the writing-side
     half round 1 Leg 5 found missing.

Synthetic keys only, generated in-process. The whole module skips
when the `pqcrypto` backend is not installed.
"""

from __future__ import annotations

import base64

import pytest

pytest.importorskip("pqcrypto", reason="PQ backend not installed")

from typer.testing import CliRunner

from spif import Node, Provenance, SPIFDocument, SPIFReader, SPIFWriter
from spif.cli import app
from spif.crypto import sign_document
from spif.pq_hybrid import (
    HYBRID_ALGORITHM,
    HYBRID_SIG_LEN,
    PQ_ONLY_ALGORITHM,
    assess_pq_entry,
    generate_hybrid_keypair,
    hybrid_sign_message,
    hybrid_signer_id,
    sign_document_hybrid,
    sign_document_pq_only,
    verify_hybrid_signature,
)
import spif.pq_hybrid as pq_hybrid
from spif.reader import SPIFSignatureError, _find_first_auth_chunk_offset
from spif.trust import verify_artifact
from spif.types import Signature

ORIGINAL_TEXT = "attested: payee is Alice, amount 100"
TAMPERED_TEXT = "attested: payee is Mallory, amount 100000"


def _doc(text: str) -> SPIFDocument:
    return SPIFDocument(
        payload=[Node(id="n1", type="fact", value=text)],
        provenance=Provenance(
            source_model="pq-hardening", timestamp_ms=1_700_000_000_000
        ),
    )


def _body(data: bytes) -> bytes:
    return data[: _find_first_auth_chunk_offset(data)]


def _with_signature(data: bytes, *, algorithm, signer, signature) -> bytes:
    doc = SPIFReader().decode(data)
    doc.signature = Signature(
        algorithm=algorithm,
        signer=signer,
        signature=signature,
        key_id=doc.signature.key_id,
    )
    return SPIFWriter().encode(doc)


def _sign_mixed(text, ed_priv, ml_sk, signer_field) -> bytes:
    """The round-2 splice construction: components produced by
    whichever private keys the caller supplies, under whichever
    signer field the caller supplies."""
    doc = _doc(text)
    writer = SPIFWriter()
    doc.signature = Signature(
        algorithm=HYBRID_ALGORITHM, signer=signer_field,
        signature=b"\x00" * HYBRID_SIG_LEN,
    )
    dummy = writer.encode(doc)
    body = dummy[: _find_first_auth_chunk_offset(dummy)]
    doc.signature = Signature(
        algorithm=HYBRID_ALGORITHM, signer=signer_field,
        signature=hybrid_sign_message(ed_priv, ml_sk, body),
    )
    return writer.encode(doc)


@pytest.fixture(scope="module")
def victim():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def attacker():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def original(victim) -> bytes:
    return sign_document_hybrid(
        _doc(ORIGINAL_TEXT),
        victim.ed_private_key, victim.ml_secret_key, victim.ml_public_key,
    )


@pytest.fixture(scope="module")
def forged(original, victim) -> bytes:
    """Round-1 transplant forgery: tampered body, Ed25519 component
    genuinely verifying over it, original ML-DSA component."""
    tampered_genuine = sign_document_hybrid(
        _doc(TAMPERED_TEXT),
        victim.ed_private_key, victim.ml_secret_key, victim.ml_public_key,
    )
    orig_sig = SPIFReader().decode(original).signature.signature
    tamp = SPIFReader().decode(tampered_genuine)
    forged_sig = tamp.signature.signature[:64] + orig_sig[64:]
    return _with_signature(
        tampered_genuine,
        algorithm=HYBRID_ALGORITHM,
        signer=tamp.signature.signer,
        signature=forged_sig,
    )


@pytest.fixture(scope="module")
def downgraded(original, victim) -> bytes:
    """Round-1 Leg 3: genuine hybrid stripped to a plain ed25519
    entry (ed25519 component + ed25519-only signer field)."""
    sig = SPIFReader().decode(original).signature
    return _with_signature(
        original,
        algorithm="ed25519",
        signer=base64.b64encode(victim.ed_public_bytes).decode("ascii"),
        signature=sig.signature[:64],
    )


@pytest.fixture(scope="module")
def splice(victim, attacker) -> bytes:
    """Round-2 Leg A threat-model splice: signer field = victim's
    ed25519 public half + attacker's ML-DSA half; ed component forged
    (victim's real key, in-test), ML component the attacker's genuine
    signature. Verifies EVERYWHERE unpinned."""
    field = hybrid_signer_id(victim.ed_public_bytes, attacker.ml_public_key)
    return _sign_mixed(
        TAMPERED_TEXT, victim.ed_private_key, attacker.ml_secret_key, field
    )


@pytest.fixture(scope="module")
def second():
    return generate_hybrid_keypair()


def _sign_multisig(text, keypairs) -> bytes:
    """A MULTISIG artifact genuinely signed by every keypair."""
    doc = _doc(text)
    writer = SPIFWriter()
    doc.signatures = [
        Signature(algorithm=HYBRID_ALGORITHM, signer=kp.signer_id,
                  signature=b"\x00" * HYBRID_SIG_LEN)
        for kp in keypairs
    ]
    dummy = writer.encode(doc)
    body = dummy[: _find_first_auth_chunk_offset(dummy)]
    doc.signatures = [
        Signature(
            algorithm=HYBRID_ALGORITHM, signer=kp.signer_id,
            signature=hybrid_sign_message(
                kp.ed_private_key, kp.ml_secret_key, body),
        )
        for kp in keypairs
    ]
    return writer.encode(doc)


@pytest.fixture(scope="module")
def multisig(victim, second) -> bytes:
    return _sign_multisig(ORIGINAL_TEXT, [victim, second])


@pytest.fixture(scope="module")
def classical(victim) -> bytes:
    return sign_document(_doc(ORIGINAL_TEXT), victim.ed_private_key)


@pytest.fixture(scope="module")
def pq_only(victim) -> bytes:
    return sign_document_pq_only(
        _doc(ORIGINAL_TEXT), victim.ml_secret_key, victim.ml_public_key
    )


# ---------------------------------------------------------------------------
# FIX 1 — signer / algorithm pinning
# ---------------------------------------------------------------------------

class TestFix1Pinning:
    def test_splice_unpinned_still_verifies(self, splice):
        """Control, updated for §7.10 (v1.5): without a pin the splice
        still verifies CRYPTOGRAPHICALLY (both legs, bool reader
        surface) — but the construction change now caps it: the
        strict hybrid verifier no longer blesses an unpinned unbound
        entry, and the trust status is UNBOUND, not VALID. (At the
        Dec-4 landing the pin was the only closure; §7.10 is the
        format-level fix this control now measures against.)"""
        assert verify_hybrid_signature(splice) is False
        assert SPIFReader().verify_signature(splice) is True
        report = verify_artifact(splice, require_pq=True)
        assert report.trust_status == "UNBOUND"
        assert report.signature_status == "valid"

    def test_splice_rejected_under_victim_composite_pin_trust(
        self, splice, victim
    ):
        report = verify_artifact(
            splice, require_pq=True, expected_signer=victim.signer_id
        )
        assert report.trust_status == "INVALID"

    def test_splice_rejected_under_victim_pin_assess(self, splice, victim):
        sig = SPIFReader().decode(splice).signature
        assessment = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(splice),
            require_pq=True, expected_signer=victim.signer_id,
        )
        assert assessment.status == "invalid"

    def test_splice_rejected_under_victim_pin_reader(self, splice, victim):
        with pytest.raises(SPIFSignatureError):
            SPIFReader(require_pq=True).verify_signature(
                splice, expected_signer=victim.signer_id
            )

    def test_splice_accepted_under_its_own_spliced_pin(self, splice):
        """Sanity: the pin compares key material — pinning the spliced
        field itself (what the artifact claims) matches it."""
        claimed = SPIFReader().decode(splice).signature.signer
        report = verify_artifact(
            splice, require_pq=True, expected_signer=claimed
        )
        assert report.trust_status == "VALID"

    def test_genuine_hybrid_under_correct_pins_valid(self, original, victim):
        report = verify_artifact(
            original,
            expected_signer=victim.signer_id,
            expected_algorithm=HYBRID_ALGORITHM,
        )
        assert report.trust_status == "VALID"
        assert SPIFReader().verify_signature(
            original,
            expected_signer=victim.signer_id,
            expected_algorithm=HYBRID_ALGORITHM,
        ) is True

    def test_genuine_hybrid_under_wrong_signer_pin_rejected(
        self, original, attacker
    ):
        report = verify_artifact(
            original, require_pq=True, expected_signer=attacker.signer_id
        )
        assert report.trust_status == "INVALID"
        sig = SPIFReader().decode(original).signature
        assessment = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(original),
            require_pq=True, expected_signer=attacker.signer_id,
        )
        assert assessment.status == "invalid"
        with pytest.raises(SPIFSignatureError):
            SPIFReader(require_pq=True).verify_signature(
                original, expected_signer=attacker.signer_id
            )

    def test_genuine_hybrid_under_wrong_algorithm_pin_rejected(self, original):
        report = verify_artifact(
            original, require_pq=True, expected_algorithm=PQ_ONLY_ALGORITHM
        )
        assert report.trust_status == "INVALID"

    def test_downgrade_rejected_under_hybrid_algorithm_pin(self, downgraded):
        report = verify_artifact(
            downgraded,
            require_pq=True,
            expected_algorithm=HYBRID_ALGORITHM,
        )
        assert report.trust_status == "INVALID"
        with pytest.raises(SPIFSignatureError):
            SPIFReader(require_pq=True).verify_signature(
                downgraded, expected_algorithm=HYBRID_ALGORITHM
            )

    def test_downgrade_unpinned_still_accepted(self, downgraded):
        """Control: the downgrade is a genuine classical entry — only
        the algorithm pin distinguishes it."""
        report = verify_artifact(downgraded, require_pq=True)
        assert report.trust_status == "VALID"

    def test_classical_entry_under_own_pins_valid(self, classical, victim):
        ed_signer = base64.b64encode(victim.ed_public_bytes).decode("ascii")
        report = verify_artifact(
            classical,
            require_pq=False,
            expected_signer=ed_signer,
            expected_algorithm="ed25519",
        )
        assert report.trust_status == "VALID"
        bad = verify_artifact(
            classical, require_pq=False, expected_algorithm=HYBRID_ALGORITHM
        )
        assert bad.trust_status == "INVALID"


# ---------------------------------------------------------------------------
# FIX 2 — PQ required by default (tri-state gate)
# ---------------------------------------------------------------------------

class TestFix2DefaultPolicy:
    def test_forged_invalid_under_default_trust(self, forged):
        report = verify_artifact(forged)
        assert report.trust_status == "INVALID"
        assert report.gate_mode == "require_pq"

    def test_forged_rejected_under_default_reader(self, forged):
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(forged)

    def test_forged_invalid_under_default_assess(self, forged):
        sig = SPIFReader().decode(forged).signature
        assessment = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(forged)
        )
        assert assessment.status == "invalid"

    def test_forged_valid_under_classical_optout(self, forged):
        """The opt-out honestly preserves the old classical behaviour
        — including the exposure it carries. §7.10 (v1.5) caps the
        verdict: the forged ed25519 leg still verifies classically
        (bool surface True), but the trust status is UNBOUND and the
        assessment status is "unbound", never VALID."""
        assert verify_artifact(forged, require_pq=False).trust_status == "UNBOUND"
        assert SPIFReader(require_pq=False).verify_signature(forged) is True
        sig = SPIFReader().decode(forged).signature
        assessment = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(forged),
            require_pq=False,
        )
        assert assessment.status == "unbound"

    def test_genuine_hybrid_valid_under_default(self, original):
        """§7.10 (v1.5): a genuine unbound hybrid under the default
        policy is capped at UNBOUND unpinned (was VALID at the Dec-4
        landing); the bool reader surface is unchanged."""
        assert verify_artifact(original).trust_status == "UNBOUND"
        assert SPIFReader().verify_signature(original) is True

    def test_classical_genuine_unverifiable_under_default(self, classical):
        report = verify_artifact(classical)
        assert report.trust_status == "UNVERIFIABLE"
        assert report.signature_status == "unverifiable"

    def test_classical_genuine_valid_under_optout(self, classical):
        assert verify_artifact(classical, require_pq=False).trust_status == "VALID"

    def test_classical_genuine_valid_under_explicit_require_pq_legacy(
        self, classical
    ):
        """Regression carve-out: explicit require_pq=True keeps the
        pre-change §7.9.2 gate semantics — the gate governs PQ-bearing
        entries; a classical entry is verified classically."""
        assert verify_artifact(classical, require_pq=True).trust_status == "VALID"

    def test_genuine_hybrid_explicit_modes_unchanged(self, original):
        """The explicit gate modes' CRYPTOGRAPHIC semantics are
        unchanged by §7.10 — both components still verify under
        require_pq, the ed25519 component under classical — but the
        trust verdict for the unbound construction is capped at
        UNBOUND in both (was VALID at the Dec-4 landing)."""
        assert verify_artifact(original, require_pq=True).trust_status == "UNBOUND"
        assert verify_artifact(original, require_pq=False).trust_status == "UNBOUND"

    def test_forged_explicit_require_pq_still_invalid(self, forged):
        assert verify_artifact(forged, require_pq=True).trust_status == "INVALID"


# ---------------------------------------------------------------------------
# FIX 3 — PQ-only writer
# ---------------------------------------------------------------------------

class TestFix3PqOnlyWriter:
    def test_writer_is_exported(self):
        assert "sign_document_pq_only" in pq_hybrid.__all__

    def test_writer_roundtrip(self, pq_only, victim):
        doc = SPIFReader().decode(pq_only)
        assert doc.signature.algorithm == "ml-dsa-65"
        assert doc.signature.signer == base64.b64encode(
            victim.ml_public_key
        ).decode("ascii")
        # The EXISTING verification path accepts it (round 1 Leg 5).
        assert verify_artifact(pq_only, require_pq=True).trust_status == "VALID"
        assert verify_artifact(pq_only).trust_status == "VALID"
        assert (
            verify_artifact(pq_only, require_pq=False).trust_status
            == "UNVERIFIABLE"
        )
        assert SPIFReader(require_pq=True).verify_signature(pq_only) is True
        with pytest.raises(SPIFSignatureError):
            SPIFReader(require_pq=False).verify_signature(pq_only)

    def test_writer_custom_signer_id(self, victim):
        data = sign_document_pq_only(
            _doc(ORIGINAL_TEXT),
            victim.ml_secret_key,
            victim.ml_public_key,
            signer_id="https://example.test/pq-signer",
        )
        doc = SPIFReader().decode(data)
        assert doc.signature.signer == "https://example.test/pq-signer"
        # Non-self-describing signer: unverifiable without known_keys,
        # valid with the key provisioned — same resolution as hybrid.
        report = verify_artifact(
            data,
            require_pq=True,
            known_keys={
                "https://example.test/pq-signer": base64.b64encode(
                    victim.ml_public_key
                ).decode("ascii")
            },
        )
        assert report.trust_status == "VALID"

    def test_writer_rejects_bad_key_lengths(self, victim):
        with pytest.raises(ValueError):
            sign_document_pq_only(_doc(ORIGINAL_TEXT), b"short",
                                  victim.ml_public_key)
        with pytest.raises(ValueError):
            sign_document_pq_only(_doc(ORIGINAL_TEXT), victim.ml_secret_key,
                                  b"short")


# ---------------------------------------------------------------------------
# FIX 1b — signer-SET pinning (expected_signers) + CLI --expect-signer
#
# The singular pin (FIX 1) forces EVERY entry to match ONE signer, so
# it cannot express a multisig expectation. The set pin requires the
# artifact's full attested signer set to equal the pinned set exactly:
# no subset, no superset. Both pins together are enforced together.
# ---------------------------------------------------------------------------

class TestFix1bSetPinning:
    def test_multisig_genuine_under_exact_set_pin_valid(
        self, multisig, victim, second
    ):
        report = verify_artifact(
            multisig,
            expected_signers={victim.signer_id, second.signer_id},
        )
        assert report.trust_status == "VALID"

    def test_multisig_subset_pin_rejected(self, multisig, victim):
        """Pinning only one of the two attesting signers fails: the
        other entry attests outside the pinned set."""
        report = verify_artifact(
            multisig, expected_signers={victim.signer_id}
        )
        assert report.trust_status == "INVALID"

    def test_multisig_superset_pin_rejected(
        self, multisig, victim, second, attacker
    ):
        """Pinning a third signer who never attested fails."""
        report = verify_artifact(
            multisig,
            expected_signers={
                victim.signer_id, second.signer_id, attacker.signer_id
            },
        )
        assert report.trust_status == "INVALID"

    def test_splice_rejected_under_victim_set_pin(self, splice, victim):
        report = verify_artifact(
            splice, require_pq=True, expected_signers={victim.signer_id}
        )
        assert report.trust_status == "INVALID"
        assert any(
            "signer set pin mismatch" in e for e in report.errors
        )

    def test_splice_accepted_under_its_own_spliced_set_pin(self, splice):
        """Sanity, mirroring the singular pin: the set pin compares
        key material — pinning exactly the spliced field the artifact
        claims matches it. The protection is pinning the GENUINE
        signer set out-of-band."""
        claimed = SPIFReader().decode(splice).signature.signer
        report = verify_artifact(
            splice, require_pq=True, expected_signers={claimed}
        )
        assert report.trust_status == "VALID"

    def test_genuine_single_under_exact_set_pin_valid(self, original, victim):
        report = verify_artifact(
            original, expected_signers={victim.signer_id}
        )
        assert report.trust_status == "VALID"

    def test_genuine_single_under_superset_set_pin_rejected(
        self, original, victim, attacker
    ):
        report = verify_artifact(
            original,
            expected_signers={victim.signer_id, attacker.signer_id},
        )
        assert report.trust_status == "INVALID"

    def test_both_pins_enforced_together(self, original, victim, attacker):
        ok = verify_artifact(
            original,
            expected_signer=victim.signer_id,
            expected_signers={victim.signer_id},
        )
        assert ok.trust_status == "VALID"
        # Singular pin satisfied, set pin not: fail closed.
        bad = verify_artifact(
            original,
            expected_signer=victim.signer_id,
            expected_signers={attacker.signer_id},
        )
        assert bad.trust_status == "INVALID"


_runner = CliRunner()


def _cli_write(tmp_path, name, data: bytes):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _cli_out(result) -> str:
    return (result.output or "") + (getattr(result, "stderr", "") or "")


class TestFix1cCliExpectSigner:
    def test_cli_genuine_under_expect_signer(self, tmp_path, original, victim):
        path = _cli_write(tmp_path, "genuine.spif", original)
        result = _runner.invoke(
            app, ["verify", "--expect-signer", victim.signer_id, str(path)]
        )
        assert result.exit_code == 0
        out = _cli_out(result)
        assert "VALID" in out and "trust report" in out

    def test_cli_splice_rejected_under_expect_signer(
        self, tmp_path, splice, victim
    ):
        path = _cli_write(tmp_path, "splice.spif", splice)
        result = _runner.invoke(
            app, ["verify", "--expect-signer", victim.signer_id, str(path)]
        )
        assert result.exit_code == 1
        assert "INVALID" in _cli_out(result)

    def test_cli_multisig_exact_set(self, tmp_path, multisig, victim, second):
        path = _cli_write(tmp_path, "multisig.spif", multisig)
        result = _runner.invoke(app, [
            "verify",
            "--expect-signer", victim.signer_id,
            "--expect-signer", second.signer_id,
            str(path),
        ])
        assert result.exit_code == 0
        assert "VALID" in _cli_out(result)

    def test_cli_multisig_subset_rejected(self, tmp_path, multisig, victim):
        path = _cli_write(tmp_path, "multisig.spif", multisig)
        result = _runner.invoke(app, [
            "verify", "--expect-signer", victim.signer_id, str(path),
        ])
        assert result.exit_code == 1
        assert "INVALID" in _cli_out(result)
