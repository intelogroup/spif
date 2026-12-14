"""
Signer-binding tests (2026-12-07) — SPEC §7.10, the format-level fix
for SPIF-HYBRID-CROSSKEY-SPLICE-001 (design: SIGNER-BINDING-DESIGN-DRAFT,
approved by Jim 2026-12-07).

Threat model (unchanged): Ed25519 fully broken, ML-DSA-65 sound.

  MECHANISM B1 — transcript binding: under the new algorithm id
     "ed25519+ml-dsa-65-bound", each hybrid component signs
     "SPIF-HYBRID-BIND-1" || ed_pub || ml_pub || signing_body, so a
     component produced for one key pairing cannot verify under any
     other signer field: re-stapled or lifted components fail BOTH
     legs, in every gate mode, pinned or not.
  Q2 CAP — the legacy unbound construction no longer earns VALID
     unpinned on status surfaces: a genuine unbound entry whose
     components verify reports UNBOUND (trust) / "unbound" (assess)
     under every gate setting. A matching signer pin (singular or
     exact set) lifts the cap — pinned verification of unbound
     entries is unchanged. Bool/raise reader surfaces keep reporting
     cryptographic validity (the cap lives on status surfaces).
  Q3 — documents only: revocation statements keep the unbound
     construction and stay authoritative for hybrid AND bound
     signers; rotation records are untouched.

One boundary is characterized, not hidden: a FRESH signature by a
composite keypair (victim ed25519 half + attacker ML-DSA half, both
legs produced over the composite's own transcript) is a signature by
a distinct joint identity — the Dec-5 "collusion form". It is not
the victim's identity: it verifies only as the composite signer, and
any pin naming the victim rejects it. With sound Ed25519 it cannot
be produced without the victim's ed25519 private key at all.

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
from spif.keystore import SPIFKeyStore
from spif.pq_hybrid import (
    BINDING_TRANSCRIPT_PREFIX,
    BOUND_HYBRID_ALGORITHM,
    HYBRID_ALGORITHM,
    HYBRID_SIG_LEN,
    assess_pq_entry,
    bound_signing_transcript,
    generate_hybrid_keypair,
    hybrid_sign_message,
    hybrid_signer_id,
    sign_document_hybrid,
    sign_document_hybrid_bound,
    verify_hybrid_signature,
)
from spif.reader import SPIFSignatureError, _find_first_auth_chunk_offset
from spif.trust import (
    create_revocation_hybrid,
    statement_is_authoritative,
    verify_artifact,
)
from spif.types import Signature

ORIGINAL_TEXT = "attested: payee is Alice, amount 100"
TAMPERED_TEXT = "attested: payee is Mallory, amount 100000"

GATES = [
    pytest.param({}, id="default"),
    pytest.param({"require_pq": True}, id="require_pq"),
    pytest.param({"require_pq": False}, id="classical"),
]


def _doc(text: str) -> SPIFDocument:
    return SPIFDocument(
        payload=[Node(id="n1", type="fact", value=text)],
        provenance=Provenance(
            source_model="signer-binding", timestamp_ms=1_700_000_000_000
        ),
    )


def _body(data: bytes) -> bytes:
    return data[: _find_first_auth_chunk_offset(data)]


def _entry(data: bytes):
    doc = SPIFReader().decode(data)
    return doc.signature


def _with_entry(data: bytes, *, algorithm, signer, signature) -> bytes:
    doc = SPIFReader().decode(data)
    doc.signature = Signature(
        algorithm=algorithm,
        signer=signer,
        signature=signature,
        key_id=doc.signature.key_id,
    )
    return SPIFWriter().encode(doc)


def _sign_mixed(text, ed_priv, ml_sk, signer_field, *, algorithm, bound_keys=None):
    """The splice construction, parameterized by construction: the
    components are produced by whichever private keys the caller
    supplies, under whichever signer field the caller supplies. For
    the bound construction the components are produced over the
    binding transcript of ``bound_keys`` = (ed_pub, ml_pub)."""
    doc = _doc(text)
    writer = SPIFWriter()
    doc.signature = Signature(
        algorithm=algorithm, signer=signer_field,
        signature=b"\x00" * HYBRID_SIG_LEN,
    )
    dummy = writer.encode(doc)
    body = dummy[: _find_first_auth_chunk_offset(dummy)]
    if algorithm == BOUND_HYBRID_ALGORITHM:
        message = bound_signing_transcript(bound_keys[0], bound_keys[1], body)
    else:
        message = body
    doc.signature = Signature(
        algorithm=algorithm, signer=signer_field,
        signature=hybrid_sign_message(ed_priv, ml_sk, message),
    )
    return writer.encode(doc)


def _sign_multisig(text, entries) -> bytes:
    """A MULTISIG artifact from (keypair, algorithm) entries, each
    genuinely signed under its own construction."""
    doc = _doc(text)
    writer = SPIFWriter()
    doc.signatures = [
        Signature(algorithm=alg, signer=kp.signer_id,
                  signature=b"\x00" * HYBRID_SIG_LEN)
        for kp, alg in entries
    ]
    dummy = writer.encode(doc)
    body = dummy[: _find_first_auth_chunk_offset(dummy)]
    sigs = []
    for kp, alg in entries:
        if alg == BOUND_HYBRID_ALGORITHM:
            message = bound_signing_transcript(
                kp.ed_public_bytes, kp.ml_public_key, body)
        else:
            message = body
        sigs.append(Signature(
            algorithm=alg, signer=kp.signer_id,
            signature=hybrid_sign_message(
                kp.ed_private_key, kp.ml_secret_key, message),
        ))
    doc.signatures = sigs
    return writer.encode(doc)


@pytest.fixture(scope="module")
def victim():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def attacker():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def second():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def bound_artifact(victim) -> bytes:
    return sign_document_hybrid_bound(
        _doc(ORIGINAL_TEXT),
        victim.ed_private_key, victim.ml_secret_key, victim.ml_public_key,
    )


@pytest.fixture(scope="module")
def unbound_artifact(victim) -> bytes:
    return sign_document_hybrid(
        _doc(ORIGINAL_TEXT),
        victim.ed_private_key, victim.ml_secret_key, victim.ml_public_key,
    )


@pytest.fixture(scope="module")
def splice_unbound(victim, attacker) -> bytes:
    """The round-2 threat-model splice, unbound construction: victim
    ed25519 half + attacker ML-DSA half, both legs over the body."""
    field = hybrid_signer_id(victim.ed_public_bytes, attacker.ml_public_key)
    return _sign_mixed(
        TAMPERED_TEXT, victim.ed_private_key, attacker.ml_secret_key,
        field, algorithm=HYBRID_ALGORITHM,
    )


# ---------------------------------------------------------------------------
# The bound construction
# ---------------------------------------------------------------------------

class TestBoundConstruction:
    def test_transcript_framing_is_pinned(self, victim):
        body = b"signing body"
        transcript = bound_signing_transcript(
            victim.ed_public_bytes, victim.ml_public_key, body)
        assert BINDING_TRANSCRIPT_PREFIX == b"SPIF-HYBRID-BIND-1"
        assert len(BINDING_TRANSCRIPT_PREFIX) == 18
        assert transcript == (
            b"SPIF-HYBRID-BIND-1" + victim.ed_public_bytes
            + victim.ml_public_key + body
        )
        assert len(transcript) == 18 + 32 + 1952 + len(body)

    def test_bound_writer_shape(self, bound_artifact, victim):
        sig = _entry(bound_artifact)
        assert sig.algorithm == BOUND_HYBRID_ALGORITHM
        assert sig.signer == victim.signer_id
        assert len(sig.signature) == HYBRID_SIG_LEN

    @pytest.mark.parametrize("gate", GATES)
    def test_bound_genuine_valid_all_gates(self, bound_artifact, gate):
        r = verify_artifact(bound_artifact, **gate)
        assert r.trust_status == "VALID"
        assert r.signature_status == "valid"

    @pytest.mark.parametrize("gate", GATES)
    def test_bound_genuine_assess_valid(self, bound_artifact, gate):
        sig = _entry(bound_artifact)
        a = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(bound_artifact),
            **gate)
        assert a.status == "valid"

    def test_bound_genuine_reader_and_strict_verifier(self, bound_artifact):
        assert SPIFReader().verify_signature(bound_artifact) is True
        assert SPIFReader().verify_signature(
            bound_artifact, require_pq=True) is True
        assert SPIFReader().verify_signature(
            bound_artifact, require_pq=False) is True
        assert verify_hybrid_signature(bound_artifact) is True

    def test_bound_named_id_binds_resolved_material(self, victim):
        name = "urn:example:alice"
        material = base64.b64encode(
            victim.ed_public_bytes + victim.ml_public_key).decode("ascii")
        data = sign_document_hybrid_bound(
            _doc(ORIGINAL_TEXT),
            victim.ed_private_key, victim.ml_secret_key,
            victim.ml_public_key, signer_id=name,
        )
        # No material anywhere: a bound entry cannot be verified at
        # all without its resolved keys (SPEC §7.10.1).
        assert verify_artifact(data).trust_status == "UNVERIFIABLE"
        # Provisioned with the signer's own material: VALID.
        r = verify_artifact(data, known_keys={name: material})
        assert r.trust_status == "VALID"
        # Provisioned with different material: the transcript commits
        # to the resolved keys, so this is a forgery, not a fallback.
        other = generate_hybrid_keypair()
        wrong = base64.b64encode(
            other.ed_public_bytes + other.ml_public_key).decode("ascii")
        r = verify_artifact(data, known_keys={name: wrong})
        assert r.trust_status == "INVALID"

    def test_bound_wrong_length_signature_invalid(self, bound_artifact):
        sig = _entry(bound_artifact)
        data = _with_entry(
            bound_artifact, algorithm=BOUND_HYBRID_ALGORITHM,
            signer=sig.signer, signature=sig.signature[:64])
        for gate in ({}, {"require_pq": True}, {"require_pq": False}):
            assert verify_artifact(data, **gate).trust_status == "INVALID"

    def test_bound_tampered_body_invalid(self, bound_artifact, victim):
        sig = _entry(bound_artifact)
        doc = SPIFReader().decode(bound_artifact)
        doc.payload[0].value = TAMPERED_TEXT
        doc.signature = sig
        data = SPIFWriter().encode(doc)
        assert verify_artifact(data).trust_status == "INVALID"
        assert verify_hybrid_signature(data) is False


# ---------------------------------------------------------------------------
# The splice, flipped for bound entries
# ---------------------------------------------------------------------------

class TestBoundSpliceFlips:
    def test_restapled_field_swap_invalid(self, bound_artifact, victim,
                                          attacker):
        """Genuine bound components, signer field's ML half swapped
        for the attacker's: the transcript names the victim's pairing,
        so BOTH legs fail — in every gate mode, unpinned."""
        sig = _entry(bound_artifact)
        spliced_field = hybrid_signer_id(
            victim.ed_public_bytes, attacker.ml_public_key)
        data = _with_entry(
            bound_artifact, algorithm=BOUND_HYBRID_ALGORITHM,
            signer=spliced_field, signature=sig.signature)
        for gate in ({}, {"require_pq": True}, {"require_pq": False}):
            assert verify_artifact(data, **gate).trust_status == "INVALID"
        assert verify_hybrid_signature(data) is False
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(data)

    def test_lifted_components_invalid(self, victim, attacker):
        """Components lifted from two genuine bound artifacts over the
        same body, stapled under the spliced field: each component was
        produced over a transcript naming its own pairing."""
        a = sign_document_hybrid_bound(
            _doc(ORIGINAL_TEXT), victim.ed_private_key,
            victim.ml_secret_key, victim.ml_public_key)
        b = sign_document_hybrid_bound(
            _doc(ORIGINAL_TEXT), attacker.ed_private_key,
            attacker.ml_secret_key, attacker.ml_public_key)
        ea, eb = _entry(a), _entry(b)
        assert _body(a) == _body(b)  # same doc, same body
        spliced_field = hybrid_signer_id(
            victim.ed_public_bytes, attacker.ml_public_key)
        stapled = ea.signature[:64] + eb.signature[64:]
        data = _with_entry(
            a, algorithm=BOUND_HYBRID_ALGORITHM,
            signer=spliced_field, signature=stapled)
        for gate in ({}, {"require_pq": True}, {"require_pq": False}):
            assert verify_artifact(data, **gate).trust_status == "INVALID"

    def test_fresh_mixed_under_victim_field_invalid(self, victim, attacker):
        """Fresh-mixed bound components under the VICTIM's genuine
        signer field: the ML leg was not produced by the victim's
        ML-DSA key over the victim-pairing transcript, so the PQ
        gates reject it. Under the classical gate only the ed25519
        leg is checked — it is genuine (produced by the victim's key
        over this transcript), so the entry earns the classical
        verdict, exactly the §7.9.2 gate semantics."""
        data = _sign_mixed(
            TAMPERED_TEXT, victim.ed_private_key, attacker.ml_secret_key,
            victim.signer_id, algorithm=BOUND_HYBRID_ALGORITHM,
            bound_keys=(victim.ed_public_bytes, victim.ml_public_key))
        assert verify_artifact(data).trust_status == "INVALID"
        assert verify_artifact(
            data, require_pq=True).trust_status == "INVALID"
        assert verify_artifact(
            data, require_pq=False).trust_status == "VALID"

    def test_restapled_splice_pinned_to_victim_invalid(
            self, bound_artifact, victim, attacker):
        sig = _entry(bound_artifact)
        spliced_field = hybrid_signer_id(
            victim.ed_public_bytes, attacker.ml_public_key)
        data = _with_entry(
            bound_artifact, algorithm=BOUND_HYBRID_ALGORITHM,
            signer=spliced_field, signature=sig.signature)
        r = verify_artifact(data, expected_signer=victim.signer_id)
        assert r.trust_status == "INVALID"

    def test_fresh_composite_is_a_distinct_signer(
            self, victim, attacker):
        """Characterized boundary (Dec-5 collusion form): both legs
        freshly produced over the COMPOSITE pairing's transcript form
        a signature by that composite identity — not by the victim.
        It verifies only as the composite signer, and a pin naming
        the victim rejects it."""
        field = hybrid_signer_id(victim.ed_public_bytes, attacker.ml_public_key)
        data = _sign_mixed(
            TAMPERED_TEXT, victim.ed_private_key, attacker.ml_secret_key,
            field, algorithm=BOUND_HYBRID_ALGORITHM,
            bound_keys=(victim.ed_public_bytes, attacker.ml_public_key))
        r = verify_artifact(data)
        assert r.signers == [field]
        assert field != victim.signer_id
        assert r.trust_status == "VALID"  # as the composite, not the victim
        r = verify_artifact(data, expected_signer=victim.signer_id)
        assert r.trust_status == "INVALID"


# ---------------------------------------------------------------------------
# The cap on the unbound construction (Q2)
# ---------------------------------------------------------------------------

class TestUnboundCap:
    @pytest.mark.parametrize("gate", GATES)
    def test_genuine_unbound_capped_all_gates(self, unbound_artifact, gate):
        r = verify_artifact(unbound_artifact, **gate)
        assert r.trust_status == "UNBOUND"
        # The cryptography is valid; only the trust status is capped.
        assert r.signature_status == "valid"

    @pytest.mark.parametrize("gate", GATES)
    def test_assess_unbound_capped_all_gates(self, unbound_artifact, gate):
        sig = _entry(unbound_artifact)
        a = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(unbound_artifact),
            **gate)
        assert a.status == "unbound"
        assert a.legs["ed25519"] == "verified"

    def test_unbound_pinned_singular_valid(self, unbound_artifact, victim):
        r = verify_artifact(unbound_artifact, expected_signer=victim.signer_id)
        assert r.trust_status == "VALID"
        sig = _entry(unbound_artifact)
        a = assess_pq_entry(
            sig.algorithm, sig.signer, sig.signature, _body(unbound_artifact),
            expected_signer=victim.signer_id)
        assert a.status == "valid"

    def test_unbound_pinned_set_valid(self, unbound_artifact, victim):
        r = verify_artifact(
            unbound_artifact, expected_signers={victim.signer_id})
        assert r.trust_status == "VALID"

    def test_known_keys_alone_do_not_lift_cap(self, victim):
        name = "urn:example:alice-unbound"
        material = base64.b64encode(
            victim.ed_public_bytes + victim.ml_public_key).decode("ascii")
        data = sign_document_hybrid(
            _doc(ORIGINAL_TEXT), victim.ed_private_key,
            victim.ml_secret_key, victim.ml_public_key, signer_id=name)
        r = verify_artifact(data, known_keys={name: material})
        assert r.trust_status == "UNBOUND"  # resolution is not pinning
        r = verify_artifact(
            data, known_keys={name: material},
            expected_signer=victim.signer_id)
        assert r.trust_status == "VALID"  # material pin lifts it

    def test_splice_unbound_now_capped(self, splice_unbound):
        """The round-2 exposure, post-fix: the unpinned splice no
        longer earns indistinguishable VALID on any status surface,
        and the strict hybrid verifier no longer blesses it."""
        for gate in ({}, {"require_pq": True}, {"require_pq": False}):
            r = verify_artifact(splice_unbound, **gate)
            assert r.trust_status == "UNBOUND"
            assert r.signature_status == "valid"
        assert verify_hybrid_signature(splice_unbound) is False

    def test_reader_bool_surface_unchanged_by_cap(self, unbound_artifact,
                                                  splice_unbound):
        """Bool/raise surfaces report cryptographic validity: the cap
        lives on status surfaces only (SPEC §7.10.2)."""
        assert SPIFReader().verify_signature(unbound_artifact) is True
        assert SPIFReader().verify_signature(splice_unbound) is True

    def test_unbound_bad_component_still_invalid(self, victim, attacker):
        """Crypto dominates the cap where the failing component is
        checked: under the PQ gates the attacker's ML leg fails
        against the victim's field, so the verdict is INVALID, never
        UNBOUND. Under the classical gate the ML leg is not checked
        and the ed25519 leg is genuine — the Dec-5 (a′) semantics —
        so the entry is capped UNBOUND there, not INVALID."""
        data = _sign_mixed(
            TAMPERED_TEXT, victim.ed_private_key, attacker.ml_secret_key,
            victim.signer_id, algorithm=HYBRID_ALGORITHM)
        assert verify_artifact(data).trust_status == "INVALID"
        assert verify_artifact(
            data, require_pq=True).trust_status == "INVALID"
        assert verify_artifact(
            data, require_pq=False).trust_status == "UNBOUND"

    def test_unbound_unresolvable_still_unverifiable(self, victim):
        data = sign_document_hybrid(
            _doc(ORIGINAL_TEXT), victim.ed_private_key,
            victim.ml_secret_key, victim.ml_public_key,
            signer_id="urn:example:nobody-provisioned")
        assert verify_artifact(data).trust_status == "UNVERIFIABLE"


# ---------------------------------------------------------------------------
# Aggregation, coexistence, revocation (Q3/Q4 interactions)
# ---------------------------------------------------------------------------

class TestAggregationAndRevocation:
    def test_multisig_bound_only_valid(self, victim, second):
        data = _sign_multisig(
            ORIGINAL_TEXT,
            [(victim, BOUND_HYBRID_ALGORITHM),
             (second, BOUND_HYBRID_ALGORITHM)])
        r = verify_artifact(data)
        assert r.trust_status == "VALID"
        assert r.signature_status == "valid"

    def test_multisig_bound_and_unbound_capped(self, victim, second):
        data = _sign_multisig(
            ORIGINAL_TEXT,
            [(victim, BOUND_HYBRID_ALGORITHM),
             (second, HYBRID_ALGORITHM)])
        r = verify_artifact(data)
        assert r.trust_status == "UNBOUND"
        assert r.signature_status == "valid"

    def test_multisig_unbound_exact_set_pin_valid(self, victim, second):
        data = _sign_multisig(
            ORIGINAL_TEXT,
            [(victim, HYBRID_ALGORITHM), (second, HYBRID_ALGORITHM)])
        r = verify_artifact(
            data, expected_signers={victim.signer_id, second.signer_id})
        assert r.trust_status == "VALID"

    def test_revoked_unbound_artifact_is_revoked(self, unbound_artifact,
                                                 victim):
        """A valid revocation retracts an unbound artifact exactly as
        a valid one: REVOKED, not UNBOUND."""
        stmt = create_revocation_hybrid(
            unbound_artifact, victim.ed_private_key, victim.ml_secret_key,
            victim.ml_public_key, reason="compromised")
        r = verify_artifact(unbound_artifact, revocations=[stmt])
        assert r.trust_status == "REVOKED"
        assert len(r.revocations_applied) == 1

    def test_revocation_of_bound_artifact_applies(self, bound_artifact,
                                                  victim):
        """Statements keep the unbound construction (Q3) and stay
        authoritative for a bound signer."""
        stmt = create_revocation_hybrid(
            bound_artifact, victim.ed_private_key, victim.ml_secret_key,
            victim.ml_public_key, reason="compromised")
        r = verify_artifact(bound_artifact, revocations=[stmt])
        assert r.trust_status == "REVOKED"
        assert len(r.revocations_applied) == 1

    def test_statement_authority_ignores_cap(self, unbound_artifact, victim):
        stmt = create_revocation_hybrid(
            unbound_artifact, victim.ed_private_key, victim.ml_secret_key,
            victim.ml_public_key)
        assert statement_is_authoritative(
            stmt, {victim.signer_id}, None,
            {victim.signer_id: HYBRID_ALGORITHM}) is True
        assert statement_is_authoritative(
            stmt, {victim.signer_id}, None,
            {victim.signer_id: BOUND_HYBRID_ALGORITHM}) is True


# ---------------------------------------------------------------------------
# Keystore surface
# ---------------------------------------------------------------------------

class TestKeystoreBound:
    def test_keystore_verifies_bound_entry(self, tmp_path, victim):
        ks = SPIFKeyStore(tmp_path / "ks")
        ks.add_hybrid_key(
            "alice", victim.ed_public_bytes, victim.ml_public_key)
        data = sign_document_hybrid_bound(
            _doc(ORIGINAL_TEXT), victim.ed_private_key,
            victim.ml_secret_key, victim.ml_public_key, signer_id="alice")
        assert ks.verify(data) is True

    def test_keystore_rejects_restapled_bound(self, tmp_path, victim,
                                               attacker):
        ks = SPIFKeyStore(tmp_path / "ks")
        ks.add_hybrid_key(
            "alice", victim.ed_public_bytes, victim.ml_public_key)
        data = sign_document_hybrid_bound(
            _doc(ORIGINAL_TEXT), victim.ed_private_key,
            victim.ml_secret_key, victim.ml_public_key, signer_id="alice")
        sig = _entry(data)
        forged = _with_entry(
            data, algorithm=BOUND_HYBRID_ALGORITHM, signer="alice",
            signature=sig.signature[:64] + b"\x00" * (HYBRID_SIG_LEN - 64))
        with pytest.raises(SPIFSignatureError):
            ks.verify(forged)
        assert attacker is not None  # fixture symmetry with splice tests


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------

class TestCliBound:
    def _write(self, tmp_path, name, data):
        p = tmp_path / name
        p.write_bytes(data)
        return str(p)

    def test_cli_bound_genuine_valid(self, tmp_path, bound_artifact):
        runner = CliRunner()
        path = self._write(tmp_path, "bound.spif", bound_artifact)
        result = runner.invoke(app, ["verify", path])
        assert result.exit_code == 0
        assert "VALID" in result.output
        result = runner.invoke(app, ["verify", "--trust", path])
        assert result.exit_code == 0
        assert "VALID" in result.output

    def test_cli_unbound_genuine_unbound(self, tmp_path, unbound_artifact):
        runner = CliRunner()
        path = self._write(tmp_path, "unbound.spif", unbound_artifact)
        result = runner.invoke(app, ["verify", path])
        assert result.exit_code == 1
        assert "UNBOUND" in result.output
        result = runner.invoke(app, ["verify", "--trust", path])
        assert result.exit_code == 1
        assert "UNBOUND" in result.output
