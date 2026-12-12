"""
Round 2 of the SPIF Ed25519-break deep verification (2026-12-04).

Same threat model as round 1 (tests/test_ed25519_break_simulation.py):
Ed25519 is assumed fully broken (attacker can produce Ed25519
signatures that verify under a victim's existing public key); ML-DSA-65
is sound. Round 1 proved the verification LOGIC on the Python
implementation. This round covers:

  LEG A — CROSS-KEY MIXING: hybrid entries whose two components come
     from two DIFFERENT keypairs, spliced into one signer field. Does
     anything bind the components to one identity?
  LEG B (Python half) — the exact verdict table for the five parity
     artifacts, which the Rust test in spif-rust/tests asserts the
     Rust trust layer reproduces byte-for-byte (verdict-for-verdict).
  LEG C — PARSER FUZZ / MUTATION PRESSURE: systematic mutations of a
     genuine hybrid artifact; the parser/verifier must reject or
     return a verdict — never crash outside the library's own error
     types, never hang, never report VALID over changed signed
     content.
  LEG D — VERIFICATION-COST MEASUREMENT: wall-clock medians for
     classical / genuine-hybrid / garbage-hybrid verification and the
     garbage-vs-classical amplification factor. Measurement only.

Synthetic keys only, generated in-process. The whole module skips
when the `pqcrypto` backend is not installed.
"""

from __future__ import annotations

import base64
import json
import os
import random
import signal
import statistics
import struct
import time

import pytest

pytest.importorskip("pqcrypto", reason="PQ backend not installed")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from spif import Node, Provenance, SPIFDocument, SPIFReader, SPIFWriter
from spif.format import MAGIC
from spif.pq_hybrid import (
    HYBRID_ALGORITHM,
    HYBRID_SIG_LEN,
    PQ_ONLY_ALGORITHM,
    assess_pq_entry,
    generate_hybrid_keypair,
    hybrid_sign_message,
    hybrid_signer_id,
    ml_dsa_65_sign,
    parse_hybrid_signer,
    sign_document_hybrid,
    verify_hybrid_signature,
)
from spif.reader import SPIFError, SPIFSignatureError, _find_first_auth_chunk_offset
from spif.trust import verify_artifact
from spif.types import Signature

ORIGINAL_TEXT = "attested: payee is Alice, amount 100"
TAMPERED_TEXT = "attested: payee is Mallory, amount 100000"


def _doc(text: str) -> SPIFDocument:
    return SPIFDocument(
        payload=[Node(id="n1", type="fact", value=text)],
        provenance=Provenance(
            source_model="edbreak-r2", timestamp_ms=1_700_000_000_000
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
    """A hybrid-labelled artifact whose components are produced by
    whichever private keys the caller supplies, under whichever
    signer field the caller supplies — the splice construction."""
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
def alice():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def bob():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def mallory():
    return generate_hybrid_keypair()


@pytest.fixture(scope="module")
def original(alice) -> bytes:
    return sign_document_hybrid(
        _doc(ORIGINAL_TEXT),
        alice.ed_private_key, alice.ml_secret_key, alice.ml_public_key,
    )


# ---------------------------------------------------------------------------
# LEG A — CROSS-KEY MIXING
# ---------------------------------------------------------------------------

class TestCrossKeyMixing:
    def test_splice_preconditions(self, alice, bob):
        """The two halves of the spliced signer field really do come
        from two independently generated keypairs."""
        field = hybrid_signer_id(alice.ed_public_bytes, bob.ml_public_key)
        ed_pk, ml_pk = parse_hybrid_signer(field)
        assert ed_pk == alice.ed_public_bytes
        assert ml_pk == bob.ml_public_key
        assert field != alice.signer_id and field != bob.signer_id

    def test_collusion_splice_verifies_as_one_signer_EXPOSURE(
        self, alice, bob
    ):
        """EXPOSURE (round 2) — verdict updated for §7.10 (v1.5): an
        artifact signed with Alice's ed25519 key and Bob's ML-DSA
        key, under a signer field splicing the two public halves,
        verified on EVERY surface — strict hybrid verifier included.
        The §7.9.3 'one identity, two components' property is a
        modelling statement: verification is purely positional
        against the signer field, and nothing checks that the two
        halves were ever generated as one keypair (nothing in the
        format could). Whoever holds both private halves — two
        colluding parties, or one party holding two unrelated
        keypairs — is indistinguishable from a genuine hybrid
        signer.

        Post-§7.10: the composite still verifies CRYPTOGRAPHICALLY
        (both legs 'verified', the bool reader surface still True —
        it is a signature by that composite identity), but it no
        longer earns indistinguishable VALID unpinned: the trust
        status is capped at UNBOUND and the strict hybrid verifier
        no longer blesses an unpinned unbound entry."""
        field = hybrid_signer_id(alice.ed_public_bytes, bob.ml_public_key)
        data = _sign_mixed(
            ORIGINAL_TEXT, alice.ed_private_key, bob.ml_secret_key, field
        )
        assert verify_hybrid_signature(data) is False
        assert SPIFReader().verify_signature(data) is True
        assert SPIFReader(require_pq=True).verify_signature(data) is True
        assert verify_artifact(data).trust_status == "UNBOUND"
        report = verify_artifact(data, require_pq=True)
        assert report.trust_status == "UNBOUND"
        assert report.signature_status == "valid"
        assert report.legs_verified[0]["legs"] == {
            "ed25519": "verified", "ml-dsa-65": "verified",
        }

    def test_break_splice_victim_ed_attacker_ml_EXPOSURE(
        self, alice, mallory
    ):
        """EXPOSURE (the threat-model exploit): the signer field
        splices the VICTIM's ed25519 public key — public information,
        printed on every classical artifact the victim ever signed —
        with the ATTACKER's own ML-DSA public key. The ed25519
        component is 'forged' (produced here with the victim's real
        private key: exactly what a total Ed25519 break yields
        without it) and the ML-DSA component is the attacker's
        genuine signature with the attacker's own key. Unlike round
        1's transplant forgery, NOTHING here fails: the artifact is
        fully hybrid-VALID on every surface, strict verifier
        included, because every check is self-contained against the
        signer field. What distinguishes it from the victim's
        genuine hybrid artifacts is only the signer field itself
        (the ML half is the attacker's) — and per round 1 Leg 3, no
        shipped surface pins an expected signer."""
        field = hybrid_signer_id(alice.ed_public_bytes, mallory.ml_public_key)
        data = _sign_mixed(
            TAMPERED_TEXT, alice.ed_private_key, mallory.ml_secret_key, field
        )
        # The splice really does carry the victim's classical half.
        ed_pk, ml_pk = parse_hybrid_signer(
            SPIFReader().decode(data).signature.signer
        )
        assert ed_pk == alice.ed_public_bytes
        assert ml_pk == mallory.ml_public_key
        # ...and it verifies everywhere (round-2 verdict).
        # Post-§7.10 (v1.5): the components still verify and the bool
        # reader surface still reports cryptographic validity, but
        # the trust status is capped at UNBOUND unpinned and the
        # strict hybrid verifier no longer blesses it. Under the
        # bound construction the same splice fails outright (see
        # test_signer_binding.py).
        assert verify_hybrid_signature(data) is False
        assert SPIFReader(require_pq=True).verify_signature(data) is True
        report = verify_artifact(data, require_pq=True)
        assert report.trust_status == "UNBOUND"
        assert report.signature_status == "valid"
        assert report.legs_verified[0]["legs"] == {
            "ed25519": "verified", "ml-dsa-65": "verified",
        }

    def test_reverse_pairing_splice_also_verifies_EXPOSURE(
        self, alice, bob
    ):
        """EXPOSURE (symmetry control): the reverse splice — Bob's
        ed25519 half with Alice's ML-DSA half — verifies identically.
        The splice is not an accident of one keypair's bytes.
        Post-§7.10: capped at UNBOUND like the forward splice, and
        the strict hybrid verifier rejects it unpinned."""
        field = hybrid_signer_id(bob.ed_public_bytes, alice.ml_public_key)
        data = _sign_mixed(
            ORIGINAL_TEXT, bob.ed_private_key, alice.ml_secret_key, field
        )
        assert verify_hybrid_signature(data) is False
        assert verify_artifact(data, require_pq=True).trust_status == "UNBOUND"

    def test_components_are_bound_to_the_signer_field_keys(
        self, alice, bob
    ):
        """Control: verification IS bound — to the signer field's
        keys, not to an identity. A genuine-shaped artifact whose
        signer field names Alice's hybrid identity but whose
        components were both signed by Bob fails on both legs."""
        data = _sign_mixed(
            ORIGINAL_TEXT, bob.ed_private_key, bob.ml_secret_key,
            alice.signer_id,
        )
        assert verify_hybrid_signature(data) is False
        assert verify_artifact(data, require_pq=True).trust_status == "INVALID"
        assert verify_artifact(data).trust_status == "INVALID"
        with pytest.raises(SPIFSignatureError):
            SPIFReader().verify_signature(data)

    def test_half_mismatch_ml_leg_fails_under_named_key(
        self, alice, bob
    ):
        """Control: signer field names Alice; ed25519 component is
        Alice's (genuine), ML-DSA component is Bob's genuine
        signature. Under require_pq the ML leg fails against Alice's
        named ML key — INVALID. Classical mode checks only the
        genuine ed25519 leg — post-§7.10 it reports UNBOUND (the
        round-1 classical exposure, now capped rather than VALID)."""
        data = _sign_mixed(
            ORIGINAL_TEXT, alice.ed_private_key, bob.ml_secret_key,
            alice.signer_id,
        )
        report = verify_artifact(data, require_pq=True)
        assert report.trust_status == "INVALID"
        assert report.legs_verified[0]["legs"] == {
            "ed25519": "verified", "ml-dsa-65": "failed",
        }
        assert verify_hybrid_signature(data) is False
        assert verify_artifact(data, require_pq=False).trust_status == "UNBOUND"

    def test_multisig_spliced_entry_counts_as_full_attestation_EXPOSURE(
        self, alice, mallory
    ):
        """EXPOSURE (MULTISIG variant): a MULTISIG artifact carrying
        Alice's genuine hybrid entry plus a spliced entry (victim
        ed25519 half + attacker's ML half, forged ed component,
        genuine attacker ML component) — the spliced entry's legs
        both report 'verified', and the artifact's aggregate trust
        verdict treats it as a full second attestation. A multisig
        containing ONLY the spliced entry is likewise VALID under
        require_pq.

        Post-§7.10 (v1.5): the legs still report 'verified' and the
        signature axis still reads 'valid' — the cryptography is
        real — but the aggregate trust verdict is capped at UNBOUND
        in both shapes, because every entry is an unpinned unbound
        construction."""
        splice_field = hybrid_signer_id(
            alice.ed_public_bytes, mallory.ml_public_key
        )

        def build(entries):
            doc = _doc(TAMPERED_TEXT)
            doc.signatures = [
                Signature(algorithm=a, signer=s, signature=b"\x00" * n)
                for a, s, n in entries
            ]
            dummy = SPIFWriter().encode(doc)
            body = dummy[: _find_first_auth_chunk_offset(dummy)]
            doc.signatures = [
                Signature(
                    algorithm=a, signer=s,
                    signature=hybrid_sign_message(ed, ml, body),
                )
                for (a, s, _), (ed, ml) in entries_keys
            ]
            return SPIFWriter().encode(doc)

        genuine = (HYBRID_ALGORITHM, alice.signer_id, HYBRID_SIG_LEN)
        spliced = (HYBRID_ALGORITHM, splice_field, HYBRID_SIG_LEN)

        entries_keys = [
            (genuine, (alice.ed_private_key, alice.ml_secret_key)),
            (spliced, (alice.ed_private_key, mallory.ml_secret_key)),
        ]
        both = build([genuine, spliced])
        report = verify_artifact(both, require_pq=True)
        legs = {e["signer"]: e["legs"] for e in report.legs_verified}
        assert legs[splice_field] == {
            "ed25519": "verified", "ml-dsa-65": "verified",
        }
        assert legs[alice.signer_id] == {
            "ed25519": "verified", "ml-dsa-65": "verified",
        }
        assert report.trust_status == "UNBOUND"
        assert report.signature_status == "valid"

        entries_keys = [
            (spliced, (alice.ed_private_key, mallory.ml_secret_key)),
        ]
        only = build([spliced])
        report = verify_artifact(only, require_pq=True)
        assert report.trust_status == "UNBOUND"
        assert report.legs_verified[0]["legs"] == {
            "ed25519": "verified", "ml-dsa-65": "verified",
        }


# ---------------------------------------------------------------------------
# LEG B (Python half) — parity verdict table for the Rust test.
# The artifacts are generated by gen_r2_artifacts.py into
# spif-rust/tests/fixtures/r2/; this class asserts the PYTHON verdicts
# over the same bytes so the table in RESULTS.md is executed, not
# transcribed.
# ---------------------------------------------------------------------------

def _parity_dir():
    return os.path.join(
        os.path.dirname(__file__), "..", "..",
        "spif-rust", "tests", "fixtures", "r2",
    )


def _load_parity(name):
    path = os.path.join(_parity_dir(), name)
    if not os.path.exists(path):
        pytest.skip(f"parity artifact {name} not generated yet")
    with open(path, "rb") as f:
        return f.read()


class TestParityVerdictTable:
    def test_genuine(self):
        data = _load_parity("genuine.spif")
        # §7.10: a genuine UNBOUND-construction artifact, unpinned,
        # is capped at UNBOUND in both gate modes (was VALID).
        assert verify_artifact(data).trust_status == "UNBOUND"
        assert verify_artifact(data, require_pq=True).trust_status == "UNBOUND"

    def test_forged(self):
        data = _load_parity("forged.spif")
        assert verify_artifact(data, require_pq=True).trust_status == "INVALID"
        # Classical gate: the forged ed25519 leg verifies; §7.10 caps
        # the unbound construction at UNBOUND (was VALID).
        assert verify_artifact(data, require_pq=False).trust_status == "UNBOUND"

    def test_downgraded(self):
        data = _load_parity("downgraded.spif")
        assert verify_artifact(data, require_pq=True).trust_status == "VALID"
        assert verify_artifact(data, require_pq=False).trust_status == "VALID"

    def test_swapped(self):
        data = _load_parity("swapped.spif")
        assert verify_artifact(data, require_pq=True).trust_status == "INVALID"
        assert verify_artifact(data).trust_status == "INVALID"

    def test_pq_only(self):
        data = _load_parity("pq_only.spif")
        assert verify_artifact(data, require_pq=False).trust_status == "UNVERIFIABLE"
        assert verify_artifact(data, require_pq=True).trust_status == "VALID"

    def test_splice(self):
        data = _load_parity("splice.spif")
        # Unpinned, the round-2 cross-key splice verifies
        # cryptographically in BOTH gate modes — the exposure the
        # signer pins close (the pinned verdicts are asserted in
        # test_pq_hardening.py). Post-§7.10 the trust verdict is
        # capped at UNBOUND in both modes (was VALID).
        assert verify_artifact(data, require_pq=True).trust_status == "UNBOUND"
        assert verify_artifact(data, require_pq=False).trust_status == "UNBOUND"

    def test_multisig(self):
        data = _load_parity("multisig.spif")
        # §7.10: genuine unbound entries, unpinned — capped UNBOUND.
        assert verify_artifact(data).trust_status == "UNBOUND"
        assert verify_artifact(data, require_pq=True).trust_status == "UNBOUND"


# ---------------------------------------------------------------------------
# LEG C — PARSER FUZZ / MUTATION PRESSURE
# ---------------------------------------------------------------------------

class _CaseTimeout(Exception):
    pass


def _alarm_handler(signum, frame):
    raise _CaseTimeout()


def _chunk_spans(data: bytes):
    """[(start, payload_start, end)] for each chunk after the header."""
    spans = []
    offset = len(MAGIC) + 2
    while offset + 5 <= len(data):
        _ctype, length = struct.unpack_from(">BI", data, offset)
        end = offset + 5 + length
        if end > len(data):
            break
        spans.append((offset, offset + 5, end))
        offset = end
        if _ctype == 0xFF:
            break
    return spans


class TestMutationPressure:
    """Every mutation is fed to decode + both trust gate modes + the
    strict hybrid verifier, under a per-case alarm. Findings (crash
    outside SPIFError, hang, VALID over changed signed content) are
    written as repro artifacts + a summary JSON to the directory in
    SPIF_R2_FUZZ_OUT (default: alongside this file) and asserted
    empty at the end."""

    def test_mutation_pressure(self, original, alice):
        out_dir = os.environ.get(
            "SPIF_R2_FUZZ_OUT",
            os.path.join(os.path.dirname(__file__), "r2_fuzz_findings"),
        )
        os.makedirs(out_dir, exist_ok=True)
        findings = []
        stats = {"cases": 0, "rejected": 0, "verdicts": 0,
                 "exception_types": {}}
        deadline = time.time() + 15 * 60

        sig = SPIFReader().decode(original).signature
        body_end = _find_first_auth_chunk_offset(original)
        ed_off = original.find(bytes(sig.signature[:64]))
        ml_off = ed_off + 64
        ml_end = ml_off + 3309
        signer_off = original.find(sig.signer.encode()[:40])
        assert 0 < ed_off < ml_off < ml_end <= len(original)
        assert signer_off > 0

        def region(off):
            if off < body_end:
                return "body"
            if ed_off <= off < ed_off + 64:
                return "ed-sig"
            if ml_off <= off < ml_end:
                return "ml-sig"
            if signer_off <= off < signer_off + len(sig.signer):
                return "signer"
            return "structure"

        old_handler = signal.signal(signal.SIGALRM, _alarm_handler)

        def run_case(mut: bytes, label: str, mut_off):
            stats["cases"] += 1
            signal.setitimer(signal.ITIMER_REAL, 5.0)
            try:
                decoded = None
                decode_error = None
                try:
                    decoded = SPIFReader().decode(mut)
                except Exception as e:  # classified below
                    decode_error = e
                rep_c = verify_artifact(mut)
                rep_p = verify_artifact(mut, require_pq=True)
                strict = verify_hybrid_signature(mut)
            except _CaseTimeout:
                findings.append((label, "hang", mut))
                return
            except Exception as e:
                tname = f"{type(e).__module__}.{type(e).__name__}"
                stats["exception_types"][tname] = \
                    stats["exception_types"].get(tname, 0) + 1
                if isinstance(e, SPIFError):
                    stats["rejected"] += 1
                else:
                    findings.append((label, f"crash:{tname}", mut))
                return
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
            stats["verdicts"] += 1
            if decode_error is not None:
                tname = (f"{type(decode_error).__module__}."
                         f"{type(decode_error).__name__}")
                stats["exception_types"][tname] = \
                    stats["exception_types"].get(tname, 0) + 1
                if isinstance(decode_error, SPIFError):
                    stats["rejected"] += 1
                else:
                    findings.append(
                        (label, f"decode-crash:{tname}", mut))
            reg = region(mut_off) if mut_off is not None else "structure"
            valids = {
                "classical": rep_c.trust_status == "VALID",
                "require_pq": rep_p.trust_status == "VALID",
                "strict": strict,
            }
            # Signed-content regions: a mutation here must never be
            # VALID anywhere. (ML-component mutations are exempt in
            # classical mode ONLY — by design the classical gate does
            # not check that leg; round 1 / conformance case 13.)
            if reg in ("body", "ed-sig", "signer") and any(valids.values()):
                findings.append((label, f"valid-on-mutation:{reg}:{valids}", mut))
            if reg == "ml-sig" and (valids["require_pq"] or valids["strict"]):
                findings.append((label, f"valid-on-mutation:ml-sig:{valids}", mut))
            if reg == "structure" and any(valids.values()):
                # Structural mutations may only stay VALID if the
                # decoded document is semantically identical.
                try:
                    same = (
                        decoded is not None
                        and decoded.payload
                        == SPIFReader().decode(original).payload
                        and decoded.signature is not None
                        and decoded.signature.signature == sig.signature
                        and decoded.signature.signer == sig.signer
                    )
                except Exception:
                    same = False
                if not same:
                    findings.append(
                        (label, f"valid-on-mutation:structure:{valids}", mut))

        rng = random.Random(20261204)
        cases = []

        # 1. Bit flips: every body offset; signer region sampled;
        #    ed component every offset; ml component sampled + edges.
        flip_offsets = list(range(0, body_end))
        flip_offsets += list(range(signer_off, signer_off + len(sig.signer), 7))
        flip_offsets += list(range(ed_off, ed_off + 64))
        flip_offsets += list(range(ml_off, ml_end, 13))
        flip_offsets += list(range(ml_off, ml_off + 32))
        flip_offsets += list(range(ml_end - 32, ml_end))
        for off in flip_offsets:
            for bit in (0, 7):
                m = bytearray(original)
                m[off] ^= (1 << bit)
                cases.append((bytes(m), f"flip@{off}b{bit}", off))

        # 2. Truncations at structural boundaries + sig boundaries.
        trunc_points = set()
        for start, _ps, end in _chunk_spans(original):
            trunc_points.update({start, start + 1, end - 1, end})
        trunc_points.update({ed_off, ed_off + 32, ed_off + 64,
                             ml_off + 1654, ml_end - 1, ml_end,
                             len(original) - 1})
        for n in sorted(t for t in trunc_points if 0 < t < len(original)):
            cases.append((original[:n], f"trunc@{n}", None))

        # 3. Corrupted chunk length fields.
        for start, _ps, end in _chunk_spans(original):
            true_len = end - start - 5
            for fake in (0, 1, true_len - 1, true_len + 1,
                         0x7FFFFFFF, 0xFFFFFFFF):
                if fake == true_len or fake < 0:
                    continue
                m = bytearray(original)
                struct.pack_into(">I", m, start + 1, fake)
                cases.append((bytes(m), f"len@{start}={fake}", None))

        # 4. Duplicated chunks.
        for start, _ps, end in _chunk_spans(original):
            m = original[:end] + original[start:end] + original[end:]
            cases.append((m, f"dup@{start}", None))

        for mut, label, off in cases:
            if stats["cases"] >= 20000 or time.time() > deadline:
                break
            run_case(mut, label, off)

        signal.signal(signal.SIGALRM, old_handler)

        for i, (label, kind, mut) in enumerate(findings):
            with open(os.path.join(out_dir, f"finding-{i:03d}.bin"), "wb") as f:
                f.write(mut)
            findings[i] = (label, kind, f"finding-{i:03d}.bin")
        summary = {
            "cases": stats["cases"],
            "rejected_with_spiferror": stats["rejected"],
            "verdicts_returned": stats["verdicts"],
            "exception_types": stats["exception_types"],
            "findings": [
                {"case": label, "kind": kind, "repro": repro}
                for label, kind, repro in findings
            ],
        }
        with open(os.path.join(out_dir, "fuzz-summary.json"), "w") as f:
            json.dump(summary, f, indent=2)
        print(json.dumps(summary, indent=2))
        assert not findings, f"mutation findings: {findings}"


# ---------------------------------------------------------------------------
# LEG D — VERIFICATION-COST MEASUREMENT (no pass/fail beyond sanity)
# ---------------------------------------------------------------------------

def _median_ms(fn, reps):
    samples = []
    for _ in range(reps):
        t0 = time.perf_counter_ns()
        fn()
        samples.append((time.perf_counter_ns() - t0) / 1e6)
    return statistics.median(samples)


class TestVerificationCost:
    def test_verification_cost(self, original, alice):
        from spif.crypto import sign_document

        classical = sign_document(_doc(ORIGINAL_TEXT), alice.ed_private_key)

        rng = random.Random(42)
        garbage_sig = bytearray(
            SPIFReader().decode(original).signature.signature)
        garbage_sig[64:] = rng.randbytes(3309)
        garbage = _with_signature(
            original, algorithm=HYBRID_ALGORITHM,
            signer=alice.signer_id, signature=bytes(garbage_sig),
        )
        # Sanity: the three classes are what they claim to be.
        # (§7.10: the genuine unbound hybrid is capped at UNBOUND
        # unpinned; the cost profile is unchanged — both components
        # are still verified before the cap is applied.)
        assert verify_artifact(classical, require_pq=False).trust_status == "VALID"
        assert verify_artifact(original, require_pq=True).trust_status == "UNBOUND"
        assert verify_artifact(garbage, require_pq=True).trust_status == "INVALID"

        for data in (classical, original, garbage):  # warmup
            verify_artifact(data, require_pq=True)

        a = _median_ms(lambda: verify_artifact(classical), 100)
        b = _median_ms(lambda: verify_artifact(original, require_pq=True), 50)
        c = _median_ms(lambda: verify_artifact(garbage, require_pq=True), 50)

        batch_n = 100
        t0 = time.perf_counter_ns()
        for _ in range(batch_n):
            verify_artifact(garbage, require_pq=True)
        batch_ms = (time.perf_counter_ns() - t0) / 1e6

        result = {
            "machine": os.uname()._asdict() if hasattr(os.uname(), "_asdict")
            else str(os.uname()),
            "method": "time.perf_counter_ns around spif.trust.verify_artifact; "
                      "median of reps after 1 warmup pass per class",
            "classical_ed25519_only_median_ms": a,
            "genuine_hybrid_require_pq_median_ms": b,
            "garbage_hybrid_require_pq_median_ms": c,
            "garbage_batch_100_total_ms": batch_ms,
            "garbage_batch_100_per_item_ms": batch_ms / batch_n,
            "amplification_garbage_vs_classical": c / a if a else None,
            "amplification_genuine_hybrid_vs_classical": b / a if a else None,
        }
        out = os.environ.get("SPIF_R2_PERF_OUT")
        if out:
            with open(out, "w") as f:
                json.dump(result, f, indent=2)
        print(json.dumps(result, indent=2))
