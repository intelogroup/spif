"""Generate the §7.10 signer-binding shared artifacts for the Rust
acceptance suite (spif-rust/tests/pq_binding.rs).

Writes, with FIXED synthetic ed25519 keys (seed-derived, test-only)
and fresh ML-DSA keys (random per generation — the verdicts, not the
bytes, are what the suite pins):

  spif-rust/tests/fixtures/binding/
    bound_genuine.spif    — victim's genuine bound artifact (§7.10)
    bound_restapled.spif  — bound_genuine with the signer field's
                            ML-DSA half swapped for the attacker's
                            (components unchanged): INVALID
    unbound_genuine.spif  — victim's genuine unbound artifact:
                            UNBOUND unpinned, VALID pinned
    splice_unbound.spif   — the round-2 threat-model splice (victim
                            ed25519 half + attacker ML-DSA half,
                            unbound construction): UNBOUND unpinned,
                            INVALID pinned to the victim

The victim keypair is shared across the four artifacts so the Rust
suite can take the victim's signer id from unbound_genuine.spif.

Run with the project venv and PYTHONPATH=<worktree>/spif-py.
"""

from __future__ import annotations

import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from spif import Node, Provenance, SPIFDocument, SPIFReader, SPIFWriter
from spif.pq_hybrid import (
    BOUND_HYBRID_ALGORITHM,
    HYBRID_ALGORITHM,
    HYBRID_SIG_LEN,
    HybridKeyPair,
    generate_ml_dsa_65_keypair,
    hybrid_sign_message,
    hybrid_signer_id,
    sign_document_hybrid,
    sign_document_hybrid_bound,
)
from spif.reader import _find_first_auth_chunk_offset
from spif.types import Signature

ORIGINAL_TEXT = "attested: payee is Alice, amount 100"
TAMPERED_TEXT = "attested: payee is Mallory, amount 100000"

OUT = os.path.join(
    os.path.dirname(__file__), "..", "..",
    "spif-rust", "tests", "fixtures", "binding",
)


def _seeded_keypair(label: str) -> HybridKeyPair:
    seed = hashlib.sha256(f"spif-binding-fixture:{label}".encode()).digest()
    ed = Ed25519PrivateKey.from_private_bytes(seed)
    ml_pk, ml_sk = generate_ml_dsa_65_keypair()
    return HybridKeyPair(
        ed_private_key=ed, ml_public_key=ml_pk, ml_secret_key=ml_sk)


def _doc(text):
    return SPIFDocument(
        payload=[Node(id="n1", type="fact", value=text)],
        provenance=Provenance(
            source_model="signer-binding", timestamp_ms=1_700_000_000_000
        ),
    )


def _sign_mixed(text, ed_priv, ml_sk, signer_field) -> bytes:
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


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    victim = _seeded_keypair("victim")
    attacker = _seeded_keypair("attacker")

    bound = sign_document_hybrid_bound(
        _doc(ORIGINAL_TEXT), victim.ed_private_key, victim.ml_secret_key,
        victim.ml_public_key)
    with open(os.path.join(OUT, "bound_genuine.spif"), "wb") as f:
        f.write(bound)

    doc = SPIFReader().decode(bound)
    doc.signature = Signature(
        algorithm=BOUND_HYBRID_ALGORITHM,
        signer=hybrid_signer_id(victim.ed_public_bytes, attacker.ml_public_key),
        signature=doc.signature.signature,
        key_id=doc.signature.key_id,
    )
    with open(os.path.join(OUT, "bound_restapled.spif"), "wb") as f:
        f.write(SPIFWriter().encode(doc))

    unbound = sign_document_hybrid(
        _doc(ORIGINAL_TEXT), victim.ed_private_key, victim.ml_secret_key,
        victim.ml_public_key)
    with open(os.path.join(OUT, "unbound_genuine.spif"), "wb") as f:
        f.write(unbound)

    splice_field = hybrid_signer_id(
        victim.ed_public_bytes, attacker.ml_public_key)
    splice = _sign_mixed(
        TAMPERED_TEXT, victim.ed_private_key, attacker.ml_secret_key,
        splice_field)
    with open(os.path.join(OUT, "splice_unbound.spif"), "wb") as f:
        f.write(splice)

    print(f"wrote 4 binding fixtures to {OUT}")


if __name__ == "__main__":
    main()
