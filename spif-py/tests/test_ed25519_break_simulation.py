"""
Deep-verification experiment: SPIF under a simulated total Ed25519 break.

Threat model (Dec 2, 2026 NSA/Cloudflare disclosure): an attacker can
produce Ed25519 signatures that verify under a victim's EXISTING
Ed25519 public key — the classical leg is fully broken — but has NO
break of ML-DSA-65.

Simulation method: the test holds the victim's real Ed25519 private
key and uses it to sign an attacker-chosen (tampered) body. That is
exactly the artifact a break would let an attacker fabricate without
the key. The ML-DSA-65 component is transplanted from the genuine
signature over the ORIGINAL body, so it does not cover the tampered
body. Every verdict below is produced by the real SPIF code
(reader / trust / pq_hybrid), never by reading the spec.

Legs:
  1. HYBRID HOLDS — hybrid-aware verifiers must reject the forgery.
  2. CLASSICAL-ONLY EXPOSURE — classical gate paths accept it
     (characterization of designed SPEC §7.5 behaviour under the
     simulated break; names carry EXPOSURE so the suite stays green
     while the exposure is pinned as observed fact).
  3. DOWNGRADE — a genuine hybrid artifact relabelled ed25519-only.
  4. ALGORITHM-LABEL CONFUSION — labels vs components mismatched.
  5. PQ-ONLY GAP — no shipped PQ-only writer; hand-built PQ-only
     artifacts and their verdicts per gate mode.
  6. RE-ATTESTATION SURFACE — is there any path to add ML-DSA
     coverage to an existing ed25519-only document while preserving
     its original attestation?

The whole module skips when the `pqcrypto` backend is not installed.
Synthetic keys only, generated in-process.
"""

from __future__ import annotations

import base64

import pytest

pytest.importorskip("pqcrypto", reason="PQ backend not installed")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from spif import Node, Provenance, SPIFDocument, SPIFReader, SPIFWriter
from spif.crypto import sign_document
from spif.pq_hybrid import (
    HYBRID_ALGORITHM,
    PQ_ONLY_ALGORITHM,
    assess_pq_entry,
    generate_hybrid_keypair,
    ml_dsa_65_sign,
    ml_dsa_65_verify,
    sign_document_hybrid,
    verify_hybrid_signature,
)
from spif.reader import SPIFSignatureError, _find_first_auth_chunk_offset
from spif.trust import verify_artifact
from spif.types import Signature

ORIGINAL_TEXT = "attested: payee is Alice, amount 100"
TAMPERED_TEXT = "attested: payee is Mallory, amount 100000"


def _doc(text: str) -> SPIFDocument:
    return SPIFDocument(
        payload=[Node(id="n1", type="fact", value=text)],
        provenance=Provenance(
            source_model="edbreak-sim", timestamp_ms=1_700_000_000_000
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


@pytest.fixture(scope="module")
def victim():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def original(victim) -> bytes:
    return sign_document_hybrid(
        _doc(ORIGINAL_TEXT),
        victim.ed_private_key,
        victim.ml_secret_key,
        victim.ml_public_key,
    )


@pytest.fixture(scope="module")
def tampered_genuine(victim) -> bytes:
    """The tampered content signed with BOTH genuine components —
    the control showing the code path is sound when the ML-DSA
    component also covers the tampered body."""
    return sign_document_hybrid(
        _doc(TAMPERED_TEXT),
        victim.ed_private_key,
        victim.ml_secret_key,
        victim.ml_public_key,
    )


@pytest.fixture(scope="module")
def forged(original, tampered_genuine) -> bytes:
    """THE simulated-break artifact: tampered body, an Ed25519
    component that genuinely verifies over the tampered body (what a
    break lets an attacker fabricate), and the ORIGINAL ML-DSA
    component transplanted from the untampered artifact."""
    orig_sig = SPIFReader().decode(original).signature.signature
    tamp = SPIFReader().decode(tampered_genuine)
    forged_sig = tamp.signature.signature[:64] + orig_sig[64:]
    return _with_signature(
        tampered_genuine,
        algorithm=HYBRID_ALGORITHM,
        signer=tamp.signature.signer,
        signature=forged_sig,
    )


# ---------------------------------------------------------------------------
# Controls
# ---------------------------------------------------------------------------

class TestControls:
    def test_genuine_hybrid_verifies_everywhere(self, original):
        # §7.10 (v1.5) verdict update: the genuine artifact is an
        # UNPINNED UNBOUND construction — the bool reader surface
        # still verifies it everywhere, but the strict hybrid
        # verifier no longer blesses unpinned unbound entries and
        # the trust status is capped at UNBOUND.
        assert verify_hybrid_signature(original) is False
        assert SPIFReader().verify_signature(original) is True
        assert SPIFReader(require_pq=True).verify_signature(original) is True
        assert verify_artifact(original, require_pq=True).trust_status == "UNBOUND"

    def test_genuine_tampered_content_control(self, tampered_genuine):
        # Both components genuine over the tampered body -> the
        # cryptography verifies (capped UNBOUND post-§7.10, not
        # INVALID). The forged artifact differs ONLY in the
        # transplanted ML-DSA component.
        assert verify_hybrid_signature(tampered_genuine) is False
        assert verify_artifact(
            tampered_genuine, require_pq=True).trust_status == "UNBOUND"


# ---------------------------------------------------------------------------
# Leg 1 — HYBRID HOLDS
# ---------------------------------------------------------------------------

class TestHybridHoldsUnderEd25519Break:
    def test_forgery_preconditions(self, forged, original, victim):
        """Pin the simulation itself: on the forged artifact the
        Ed25519 component DOES verify over the tampered body (the
        break), the transplanted ML-DSA component is genuine but over
        the ORIGINAL body, and does NOT verify over the tampered
        body. If these fail, the experiment is not testing what it
        claims to test."""
        body = _body(forged)
        sig = SPIFReader().decode(forged).signature.signature
        # Classical leg accepts (no exception) — the break, simulated.
        Ed25519PublicKey.from_public_bytes(victim.ed_public_bytes).verify(
            sig[:64], body
        )
        # Transplanted ML-DSA component is the genuine original one...
        orig_sig = SPIFReader().decode(original).signature.signature
        assert sig[64:] == orig_sig[64:]
        assert ml_dsa_65_verify(victim.ml_public_key, _body(original), sig[64:])
        # ...and it does not cover the tampered body.
        assert not ml_dsa_65_verify(victim.ml_public_key, body, sig[64:])

    def test_strict_hybrid_verifier_rejects_forgery(self, forged):
        assert verify_hybrid_signature(forged) is False

    def test_require_pq_reader_rejects_forgery(self, forged):
        with pytest.raises(SPIFSignatureError):
            SPIFReader(require_pq=True).verify_signature(forged)

    def test_require_pq_trust_report_is_invalid_with_leg_detail(self, forged):
        report = verify_artifact(forged, require_pq=True)
        assert report.trust_status == "INVALID"
        assert report.signature_status == "invalid"
        # The report's own structured legs show WHY: the classical
        # leg verified (the break) and the ML-DSA leg caught it.
        assert report.legs_verified[0]["legs"] == {
            "ed25519": "verified",
            "ml-dsa-65": "failed",
        }

    def test_assess_pq_entry_require_pq_is_invalid(self, forged, victim):
        sig = SPIFReader().decode(forged).signature
        assessment = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(forged),
            require_pq=True,
        )
        assert assessment.status == "invalid"
        assert "ML-DSA-65 component failed" in assessment.detail


# ---------------------------------------------------------------------------
# Leg 2 — CLASSICAL-ONLY EXPOSURE (characterization of designed
# SPEC §7.5 backward-compat behaviour under the simulated break)
# ---------------------------------------------------------------------------

class TestClassicalOnlyExposure:
    def test_classical_only_reader_accepts_forged_ed25519_EXPOSURE(self, forged):
        """EXPOSURE (round-3 update): a CLASSICAL reader verifies only
        the Ed25519 component of a hybrid entry, so under a total
        Ed25519 break it accepts the forgery outright. Since the
        hardening, the classical reader is the explicit opt-out
        (require_pq=False); the DEFAULT reader is require_pq and
        rejects the forgery."""
        assert SPIFReader(require_pq=False).verify_signature(forged) is True
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(forged)

    def test_classical_trust_report_calls_forgery_VALID_EXPOSURE(self, forged):
        """EXPOSURE (round-3 update): under the classical gate the
        trust layer reports the forged artifact VALID, with the
        ML-DSA leg recorded as not-checked. Since the hardening the
        classical gate is the explicit opt-out (require_pq=False);
        the DEFAULT gate is the PQ-required policy and reports the
        forgery INVALID with the ML-DSA leg failed."""
        report = verify_artifact(forged)
        assert report.gate_mode == "require_pq"
        assert report.trust_status == "INVALID"
        assert report.signature_status == "invalid"
        assert report.legs_verified[0]["legs"] == {
            "ed25519": "verified",
            "ml-dsa-65": "failed",
        }
        report = verify_artifact(forged, require_pq=False)
        assert report.gate_mode == "classical"
        # §7.10 (v1.5): the classical exposure is capped — UNBOUND,
        # not VALID (signature axis and legs unchanged).
        assert report.trust_status == "UNBOUND"
        assert report.signature_status == "valid"
        assert report.legs_verified[0]["legs"] == {
            "ed25519": "verified",
            "ml-dsa-65": "not-checked",
        }

    def test_assess_pq_entry_classical_mode_is_valid_EXPOSURE(self, forged):
        sig = SPIFReader().decode(forged).signature
        assessment = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(forged),
            require_pq=False,
        )
        # §7.10: capped at "unbound" (was "valid"); legs unchanged.
        assert assessment.status == "unbound"
        assert assessment.legs == {
            "ed25519": "verified",
            "ml-dsa-65": "not-checked",
        }


# ---------------------------------------------------------------------------
# Leg 3 — DOWNGRADE: genuine hybrid artifact relabelled ed25519-only
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def downgraded(original, victim) -> bytes:
    sig = SPIFReader().decode(original).signature
    return _with_signature(
        original,
        algorithm="ed25519",
        signer=base64.b64encode(victim.ed_public_bytes).decode("ascii"),
        signature=sig.signature[:64],
    )


class TestDowngrade:
    def test_downgrade_relabel_took_effect(self, downgraded):
        doc = SPIFReader().decode(downgraded)
        assert doc.signature.algorithm == "ed25519"
        assert len(doc.signature.signature) == 64

    def test_strict_hybrid_verifier_is_not_downgrade_tricked(self, downgraded):
        # The strict hybrid verifier keys on the algorithm label and
        # refuses anything that is not a hybrid entry.
        assert verify_hybrid_signature(downgraded) is False

    def test_require_pq_reader_accepts_downgrade_CHARACTERIZATION(
        self, downgraded
    ):
        """CHARACTERIZATION: require_pq is a gate mode for PQ-bearing
        entries only. A plain ed25519 entry is verified classically
        even by a require_pq reader — the flag does not force
        hybrid-ness."""
        assert SPIFReader(require_pq=True).verify_signature(downgraded) is True

    def test_require_pq_trust_accepts_downgrade_CHARACTERIZATION(
        self, downgraded
    ):
        """CHARACTERIZATION: at the trust layer a downgraded artifact
        is indistinguishable from a genuine classical artifact —
        VALID under require_pq. Only an out-of-band expectation
        (pinned algorithm / signer) could tell them apart; no shipped
        verification surface applies one."""
        report = verify_artifact(downgraded, require_pq=True)
        assert report.trust_status == "VALID"
        assert report.signature_status == "valid"


# ---------------------------------------------------------------------------
# Leg 4 — ALGORITHM-LABEL CONFUSION
# ---------------------------------------------------------------------------

class TestAlgorithmLabelConfusion:
    def test_hybrid_label_swapped_components_rejected(self, original):
        sig = SPIFReader().decode(original).signature
        swapped = _with_signature(
            original,
            algorithm=HYBRID_ALGORITHM,
            signer=sig.signer,
            signature=sig.signature[64:] + sig.signature[:64],  # ML || ED
        )
        assert verify_hybrid_signature(swapped) is False
        assert verify_artifact(swapped, require_pq=True).trust_status == "INVALID"
        # Even the classical reader rejects it: the bytes in the
        # ed25519 slot are ML-DSA bytes and fail ed25519 verification.
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(swapped)

    def test_pq_only_label_with_ed25519_bytes_rejected(self, original, victim):
        sig = SPIFReader().decode(original).signature
        confused = _with_signature(
            original,
            algorithm=PQ_ONLY_ALGORITHM,
            signer=base64.b64encode(victim.ml_public_key).decode("ascii"),
            signature=sig.signature[:64],  # ed25519 bytes under a PQ label
        )
        body = _body(confused)
        entry = SPIFReader().decode(confused).signature
        # require_pq: wrong length for ML-DSA-65 -> invalid.
        assert assess_pq_entry(
            entry.algorithm, entry.signer, entry.signature, body,
            require_pq=True,
        ).status == "invalid"
        assert verify_artifact(confused, require_pq=True).trust_status == "INVALID"
        # Classical: PQ-labelled entries are not judged at all.
        assert verify_artifact(confused, require_pq=False).trust_status == "UNVERIFIABLE"
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(confused)

    def test_ed25519_label_with_full_hybrid_blob_rejected(self, original, victim):
        sig = SPIFReader().decode(original).signature
        confused = _with_signature(
            original,
            algorithm="ed25519",
            signer=base64.b64encode(victim.ed_public_bytes).decode("ascii"),
            signature=sig.signature,  # 3373 bytes under an ed25519 label
        )
        assert verify_artifact(confused).trust_status == "INVALID"
        assert verify_artifact(confused, require_pq=True).trust_status == "INVALID"
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(confused)

    def test_hybrid_label_with_ed_only_signer_key_EXPOSURE_ADJACENT(
        self, original, victim
    ):
        """CHARACTERIZATION: hybrid label + genuine 3373-byte
        signature, but the signer field carries ONLY the ed25519 key
        (32-byte form, not the §7.9.1 concatenated form).
        Classical assessment resolves the ed component and verifies
        it (post-§7.10 the status is the capped "unbound"); require_pq
        reports UNVERIFIABLE (ML-DSA key unresolvable) — never VALID
        — and the strict hybrid verifier rejects it."""
        sig = SPIFReader().decode(original).signature
        confused = _with_signature(
            original,
            algorithm=HYBRID_ALGORITHM,
            signer=base64.b64encode(victim.ed_public_bytes).decode("ascii"),
            signature=sig.signature,
        )
        entry = SPIFReader().decode(confused).signature
        body = _body(confused)
        assert assess_pq_entry(
            entry.algorithm, entry.signer, entry.signature, body,
            require_pq=False,
        ).status == "unbound"
        assert assess_pq_entry(
            entry.algorithm, entry.signer, entry.signature, body,
            require_pq=True,
        ).status == "unverifiable"
        assert verify_hybrid_signature(confused) is False
        assert (
            verify_artifact(confused, require_pq=True).trust_status
            == "UNVERIFIABLE"
        )

    def test_pq_only_label_with_genuine_ml_component_CHARACTERIZATION(
        self, original, victim
    ):
        """CHARACTERIZATION (not a forgery): stripping the ed25519
        component and relabelling as ml-dsa-65 yields a TRUTHFUL
        PQ-only entry — the ML-DSA signature genuinely covers the
        body — so require_pq verifies it and classical mode treats
        it as invisible. Dropping the classical leg is sound;
        dropping the PQ leg (Leg 3) is the dangerous direction."""
        sig = SPIFReader().decode(original).signature
        stripped = _with_signature(
            original,
            algorithm=PQ_ONLY_ALGORITHM,
            signer=base64.b64encode(victim.ml_public_key).decode("ascii"),
            signature=sig.signature[64:],
        )
        assert verify_artifact(stripped, require_pq=True).trust_status == "VALID"
        assert verify_artifact(stripped, require_pq=False).trust_status == "UNVERIFIABLE"


# ---------------------------------------------------------------------------
# Leg 5 — PQ-ONLY GAP
# ---------------------------------------------------------------------------

def _make_pq_only_artifact(victim, text="pq only leg") -> bytes:
    """Hand-built ml-dsa-65-only artifact via low-level primitives —
    at round 1 the library shipped no PQ-only writer (see the
    characterization test below), so the test assembles one the way
    sign_document_hybrid assembles hybrid ones. (Fix 3 has since
    added sign_document_pq_only; this hand-built path stays as the
    independent construction.)"""
    doc = _doc(text)
    signer = base64.b64encode(victim.ml_public_key).decode("ascii")
    writer = SPIFWriter()
    doc.signature = Signature(
        algorithm=PQ_ONLY_ALGORITHM, signer=signer, signature=b"\x00" * 3309
    )
    dummy = writer.encode(doc)
    body = dummy[: _find_first_auth_chunk_offset(dummy)]
    doc.signature = Signature(
        algorithm=PQ_ONLY_ALGORITHM,
        signer=signer,
        signature=ml_dsa_65_sign(victim.ml_secret_key, body),
    )
    return writer.encode(doc)


class TestPQOnlyGap:
    def test_no_pq_only_signing_api_CHARACTERIZATION(self, victim):
        """CHARACTERIZATION (round-3 update): the gap this test
        originally pinned is CLOSED by Fix 3 — the shipped signing
        surface now has four document signers: crypto.sign_document
        (ed25519 only), pq_hybrid.sign_document_hybrid,
        pq_hybrid.sign_document_pq_only, and — since §7.10 (v1.5) —
        pq_hybrid.sign_document_hybrid_bound; __all__ exposes all
        three pq_hybrid signers."""
        import spif.pq_hybrid as pq

        doc_signers = [n for n in pq.__all__ if n.startswith("sign_document")]
        assert doc_signers == [
            "sign_document_hybrid", "sign_document_pq_only",
            "sign_document_hybrid_bound",
        ]
        # And the classical signer really is classical-only:
        data = sign_document(_doc("classical"), victim.ed_private_key)
        assert SPIFReader().decode(data).signature.algorithm == "ed25519"

    def test_handbuilt_pq_only_artifact_verdicts(self, victim):
        data = _make_pq_only_artifact(victim)
        # Classical trust: invisible, not invalid, never VALID.
        report = verify_artifact(data, require_pq=False)
        assert report.trust_status == "UNVERIFIABLE"
        assert report.signature_status == "unverifiable"
        # require_pq trust: the ML-DSA signature genuinely verifies.
        report = verify_artifact(data, require_pq=True)
        assert report.trust_status == "VALID"
        assert report.signature_status == "valid"
        # Classical reader refuses to judge it (raises, unverifiable).
        with pytest.raises(SPIFSignatureError) as excinfo:
            SPIFReader(require_pq=False).verify_signature(data)
        assert "cannot be verified" in str(excinfo.value)
        # require_pq reader verifies it.
        assert SPIFReader(require_pq=True).verify_signature(data) is True
        # The strict HYBRID verifier rejects it: it is not a hybrid
        # entry, and this verifier does not silently accept PQ-only.
        assert verify_hybrid_signature(data) is False


# ---------------------------------------------------------------------------
# Leg 6 — RE-ATTESTATION SURFACE
# ---------------------------------------------------------------------------

class TestReAttestationSurface:
    def test_no_reattestation_command_or_api_CHARACTERIZATION(self):
        """CHARACTERIZATION of the shipped surface (observed, not a
        feature test): the CLI exposes no re-attest / countersign /
        add-signature command, and pq_hybrid exposes no attach/add
        signing function."""
        from spif.cli import app
        import spif.pq_hybrid as pq

        names = {
            (c.name or c.callback.__name__).replace("_", "-")
            for c in app.registered_commands
        }
        assert not any(
            marker in name
            for name in names
            for marker in ("attest", "resign", "re-sign", "countersign", "add")
        )
        assert not any(
            marker in n
            for n in pq.__all__
            for marker in ("attest", "attach", "add_", "re_sign")
        )

    def test_sign_document_replaces_rather_than_adds_CHARACTERIZATION(
        self, victim
    ):
        """CHARACTERIZATION: the one shipped re-signing path,
        crypto.sign_document, REPLACES the primary signature — it
        cannot add a second attestation alongside the original."""
        other = generate_hybrid_keypair()
        data = sign_document(_doc("replace me"), victim.ed_private_key)
        doc = SPIFReader().decode(data)
        assert doc.signature is not None and not doc.signatures
        orig_signer = doc.signature.signer  # capture before in-place re-sign
        resigned = sign_document(doc, other.ed_private_key)
        doc2 = SPIFReader().decode(resigned)
        assert doc2.signature is not None and not doc2.signatures
        assert doc2.signature.signer != orig_signer

    def test_multisig_conversion_destroys_original_attestation(
        self, victim
    ):
        """Executed finding: the only mechanical route to a second
        attestation — decode an ed25519-only artifact, move its entry
        into the MULTISIG list, add a hybrid entry, re-encode —
        CHANGES the signing body (the header flags byte is inside
        the signed region), so the original ed25519 signature no
        longer verifies over the converted artifact. Variant B signs
        the hybrid entry over the CONVERTED body: the hybrid entry
        then verifies, but the original entry still fails and the
        artifact is INVALID. The original attestation cannot be
        carried forward; re-attestation by conversion does not
        exist."""
        from spif.pq_hybrid import hybrid_sign_message
        from spif.types import Signature as Sig

        ed_only = sign_document(_doc("reattest me"), victim.ed_private_key)
        orig_doc = SPIFReader().decode(ed_only)
        orig_body = _body(ed_only)
        orig_entry = orig_doc.signature

        def convert(hybrid_entry: Sig) -> bytes:
            d = SPIFReader().decode(ed_only)
            d.signature = None
            d.signatures = [orig_entry, hybrid_entry]
            return SPIFWriter().encode(d)

        # Variant A: hybrid entry signed over the ORIGINAL body.
        hyb_a = Sig(
            algorithm=HYBRID_ALGORITHM,
            signer=victim.signer_id,
            signature=hybrid_sign_message(
                victim.ed_private_key, victim.ml_secret_key, orig_body
            ),
        )
        conv_a = convert(hyb_a)
        assert _body(conv_a) != orig_body  # the root cause, observed
        report = verify_artifact(conv_a, require_pq=True)
        assert report.trust_status == "INVALID"
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(conv_a)

        # Variant B: hybrid entry signed over the CONVERTED body.
        # (Two-pass: encode once to learn the converted body, then
        # sign it and re-encode — deterministic encoding makes the
        # body stable across the two encodes.)
        probe = convert(hyb_a)
        conv_body = _body(probe)
        hyb_b = Sig(
            algorithm=HYBRID_ALGORITHM,
            signer=victim.signer_id,
            signature=hybrid_sign_message(
                victim.ed_private_key, victim.ml_secret_key, conv_body
            ),
        )
        conv_b = convert(hyb_b)
        assert _body(conv_b) == conv_body
        report = verify_artifact(conv_b, require_pq=True)
        legs = {e["algorithm"]: e["legs"] for e in report.legs_verified}
        assert legs[HYBRID_ALGORITHM] == {
            "ed25519": "verified",
            "ml-dsa-65": "verified",
        }
        assert legs["ed25519"] == {"ed25519": "failed"}  # original entry
        assert report.trust_status == "INVALID"
