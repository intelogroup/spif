"""Generate the round-2 shared artifacts (Legs B and E).

Writes, with a FIXED synthetic key (seed-derived, test-only):

  spif-rust/tests/fixtures/r2/{genuine,forged,downgraded,swapped,
  pq_only,splice,multisig}.spif
                    — the Leg B parity set (Python generates, Rust
                    verifies; the Python verdict table over the same
                    bytes is asserted in test_ed25519_break_round2.py).
                    splice = the round-2 cross-key splice against the
                    seed-derived victim (victim ed half + attacker ML
                    half); multisig = two genuine hybrid signers.
  <SPIF_R2_CLI_OUT>/{genuine,forged,pq_only}.spif + ed25519 seed file
                    — the Leg E CLI smoke set

Run with the project venv and PYTHONPATH=<worktree>/spif-py.
"""

from __future__ import annotations

import base64
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from spif import Node, Provenance, SPIFDocument, SPIFReader, SPIFWriter
from spif.pq_hybrid import (
    HYBRID_ALGORITHM,
    HYBRID_SIG_LEN,
    PQ_ONLY_ALGORITHM,
    generate_hybrid_keypair,
    hybrid_sign_message,
    hybrid_signer_id,
    ml_dsa_65_sign,
    sign_document_hybrid,
)
from spif.reader import _find_first_auth_chunk_offset
from spif.types import Signature

ORIGINAL_TEXT = "attested: payee is Alice, amount 100"
TAMPERED_TEXT = "attested: payee is Mallory, amount 100000"


def _doc(text):
    return SPIFDocument(
        payload=[Node(id="n1", type="fact", value=text)],
        provenance=Provenance(
            source_model="edbreak-r2", timestamp_ms=1_700_000_000_000
        ),
    )


def _with_signature(data, *, algorithm, signer, signature):
    doc = SPIFReader().decode(data)
    doc.signature = Signature(
        algorithm=algorithm, signer=signer, signature=signature,
        key_id=doc.signature.key_id,
    )
    return SPIFWriter().encode(doc)


def _pq_only(victim, text):
    doc = _doc(text)
    signer = base64.b64encode(victim.ml_public_key).decode("ascii")
    writer = SPIFWriter()
    doc.signature = Signature(
        algorithm=PQ_ONLY_ALGORITHM, signer=signer, signature=b"\x00" * 3309
    )
    dummy = writer.encode(doc)
    body = dummy[: _find_first_auth_chunk_offset(dummy)]
    doc.signature = Signature(
        algorithm=PQ_ONLY_ALGORITHM, signer=signer,
        signature=ml_dsa_65_sign(victim.ml_secret_key, body),
    )
    return writer.encode(doc)


def _sign_mixed(text, ed_priv, ml_sk, signer_field):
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


def _multisig(text, keypairs):
    """A MULTISIG artifact genuinely signed by every keypair."""
    doc = _doc(text)
    doc.signatures = [
        Signature(algorithm=HYBRID_ALGORITHM, signer=kp.signer_id,
                  signature=b"\x00" * HYBRID_SIG_LEN)
        for kp in keypairs
    ]
    dummy = SPIFWriter().encode(doc)
    body = dummy[: _find_first_auth_chunk_offset(dummy)]
    doc.signatures = [
        Signature(
            algorithm=HYBRID_ALGORITHM, signer=kp.signer_id,
            signature=hybrid_sign_message(
                kp.ed_private_key, kp.ml_secret_key, body),
        )
        for kp in keypairs
    ]
    return SPIFWriter().encode(doc)


def build_all():
    # Fixed ed25519 half (seed bytes 0..31) so the CLI smoke set's
    # key file is stable; ML-DSA half is random per generation —
    # verdicts do not depend on the key bytes.
    ed = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    victim = generate_hybrid_keypair(ed_private_key=ed)

    genuine = sign_document_hybrid(
        _doc(ORIGINAL_TEXT),
        victim.ed_private_key, victim.ml_secret_key, victim.ml_public_key,
    )
    tampered_genuine = sign_document_hybrid(
        _doc(TAMPERED_TEXT),
        victim.ed_private_key, victim.ml_secret_key, victim.ml_public_key,
    )
    orig_sig = SPIFReader().decode(genuine).signature.signature
    tamp = SPIFReader().decode(tampered_genuine)
    forged = _with_signature(
        tampered_genuine, algorithm=HYBRID_ALGORITHM,
        signer=tamp.signature.signer,
        signature=tamp.signature.signature[:64] + orig_sig[64:],
    )
    sig = SPIFReader().decode(genuine).signature
    downgraded = _with_signature(
        genuine, algorithm="ed25519",
        signer=base64.b64encode(victim.ed_public_bytes).decode("ascii"),
        signature=sig.signature[:64],
    )
    swapped = _with_signature(
        genuine, algorithm=HYBRID_ALGORITHM, signer=sig.signer,
        signature=sig.signature[64:] + sig.signature[:64],
    )
    pq_only = _pq_only(victim, ORIGINAL_TEXT)
    attacker = generate_hybrid_keypair()
    bob = generate_hybrid_keypair()
    splice = _sign_mixed(
        TAMPERED_TEXT, victim.ed_private_key, attacker.ml_secret_key,
        hybrid_signer_id(victim.ed_public_bytes, attacker.ml_public_key),
    )
    multisig = _multisig(ORIGINAL_TEXT, [victim, bob])
    return victim, {
        "genuine": genuine, "forged": forged, "downgraded": downgraded,
        "swapped": swapped, "pq_only": pq_only,
        "splice": splice, "multisig": multisig,
    }


def main():
    victim, artifacts = build_all()
    here = os.path.dirname(__file__)
    parity_dir = os.path.join(
        here, "..", "..", "spif-rust", "tests", "fixtures", "r2")
    os.makedirs(parity_dir, exist_ok=True)
    for name, data in artifacts.items():
        with open(os.path.join(parity_dir, f"{name}.spif"), "wb") as f:
            f.write(data)
    print(f"parity set -> {parity_dir}")

    cli_out = os.environ.get("SPIF_R2_CLI_OUT")
    if cli_out:
        os.makedirs(cli_out, exist_ok=True)
        for name in ("genuine", "forged", "pq_only"):
            with open(os.path.join(cli_out, f"{name}.spif"), "wb") as f:
                f.write(artifacts[name])
        with open(os.path.join(cli_out, "victim_ed25519.seed"), "wb") as f:
            f.write(bytes(range(32)))
        print(f"cli set -> {cli_out}")


if __name__ == "__main__":
    main()
