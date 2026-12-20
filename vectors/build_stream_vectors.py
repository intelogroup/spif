#!/usr/bin/env python3
"""
Builder for the §10.5 stream-resume prefix-binding conformance cases
(57-61; SPIF-STREAM-RESUME-CROSSSTREAM-001).

Appends cases 57-61 to the kit's manifest.json, in the style of
build_binding_vectors.py: this script replaces only its own cases,
and APPENDS pins for the new artifacts, aux files, and the new
manifest fragment to provenance-hashes.json — every pre-existing pin
is preserved byte-identical (verified in-script by recomputing the
old fragments from the final manifest).

The cases pin the §10.5 contract after the prefix-bytes rebind: a
resumed stream's CHECKSUM chains over the original stream's confirmed
prefix BYTES under the framed "SPIF-RESUME-CHAIN-1" construction, and
producing or verifying a resumed stream requires those bytes — a
resume token is an identifier, not a capability.

The streams are HAND-ASSEMBLED here (chunk framing via the writer's
canonical chunk helpers; checksums via hashlib directly), so the
vectors test both implementations against an independent construction
of the §10.5 formula rather than against the streaming writer's own
output. All bytes are deterministic (fixed header timestamp).

- 57: genuine resume of stream A. The reader holds A's token and A's
  prefix bytes. The stream verifies; payload value is A's.
- 58: cross-stream transplant — the historical Forge Test Leg 6
  artifact. Stream B's continuation presented under A's STREAM_RESUME
  claim, with the checksum computed under the SUPERSEDED construction
  `SHA-256(body_hash || body)` from A's token hash (the strongest
  artifact a token-only attacker could build before the rebind). The
  reader holds A's token and prefix bytes: the claim matches, the
  chain does not. Not verified.
- 59: the genuine stream of case 57, but the reader holds ONLY A's
  token — no prefix bytes. A token alone verifies nothing: the stream
  is refused at the STREAM_RESUME chunk (no resumed, no verified).
- 60: the genuine stream, the reader holds A's token but stream B's
  prefix bytes. The bytes do not hash to the token: refused.
- 61: the genuine stream, the reader holds A's token but a TRUNCATED
  copy of A's prefix bytes. Refused.

Expected outcomes are transcribed from §10.5 as amended — the
acceptance target the fix is written to satisfy, not a snapshot of
the pre-fix implementation's output (on the pre-fix reader, case 58
verifies and case 59 verifies).

Usage:  python build_stream_vectors.py
Requires: the spif package (chunk framing helpers only).
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "spif-py"))

import build_provenance_vectors as bpv
from spif.format import (
    MAGIC, FORMAT_VERSION, FLAG_STREAMING,
    CHUNK_HEADER, CHUNK_PAYLOAD, CHUNK_PARTIAL_TEXT, CHUNK_STREAM_RESUME,
)
from spif.types import SPIFDocument, Node, Distribution
from spif.writer import _chunk, _raw_chunk, _encode_node
from spif.format import CHUNK_CHECKSUM

HERE = Path(__file__).resolve().parent
ART = HERE / "artifacts"
AUX = HERE / "aux"
NEW_IDS = {"57", "58", "59", "60", "61"}
OLD_FRAGMENTS = {
    "manifest_cases_39_46": bpv.CASE_IDS,
    "manifest_cases_47_52": {"47", "48", "49", "50", "51", "52"},
    "manifest_cases_53_56": {"53", "54", "55", "56"},
}
TS = 1_700_000_000_000  # fixed header timestamp: deterministic artifacts

CHAIN_TAG = b"SPIF-RESUME-CHAIN-1"


def chain_checksum(prefix: bytes, body: bytes) -> bytes:
    """§10.5 step 5, constructed independently of the implementations."""
    h = hashlib.sha256()
    h.update(CHAIN_TAG)
    h.update(struct.pack(">Q", len(prefix)))
    h.update(prefix)
    h.update(struct.pack(">Q", len(body)))
    h.update(body)
    return h.digest()


def _doc(value: str) -> SPIFDocument:
    return SPIFDocument(
        payload=[Node(id="n1", type="fact", value=value,
                      confidence=Distribution(mean=0.97, var=0.01,
                                              shape="point",
                                              semantics="factual_accuracy"))],
        provenance=None, semantic=None, trace=[], trace_method="post-hoc",
        alternatives=[], delta=None, signature=None, signatures=[])


def _head() -> bytes:
    return MAGIC + bytes([FORMAT_VERSION, FLAG_STREAMING]) + _chunk(
        CHUNK_HEADER,
        {"version": FORMAT_VERSION, "flags": FLAG_STREAMING,
         "created_ms": TS},
        fast=True)


def _partial(seq: int, text: str) -> bytes:
    return _chunk(CHUNK_PARTIAL_TEXT,
                  {"node_id": "n1", "seq": seq, "text": text}, fast=True)


def _resume_chunk(seq: int, body_hash: bytes) -> bytes:
    return _chunk(CHUNK_STREAM_RESUME,
                  {"seq": seq, "body_hash": body_hash}, fast=True)


def _payload(value: str) -> bytes:
    return _chunk(CHUNK_PAYLOAD, [_encode_node(n) for n in _doc(value).payload],
                  fast=True)


def _token(seq: int, body_hash: bytes) -> str:
    return base64.urlsafe_b64encode(
        struct.pack(">I", seq) + body_hash).decode()


def build_stream(tokens: list[str], value: str):
    """Return (prefix_bytes, token, resumed_stream_bytes) for a stream
    whose first token is confirmed before the drop."""
    head = _head()
    prefix = head + _partial(0, tokens[0])
    body_hash = hashlib.sha256(prefix).digest()
    token = _token(1, body_hash)
    body = head + _resume_chunk(1, body_hash)
    for seq, text in enumerate(tokens):
        if seq == 0:
            continue  # already confirmed; the resumed writer drops it
        body += _partial(seq, text)
    body += _payload(value)
    resumed = body + _raw_chunk(CHUNK_CHECKSUM, chain_checksum(prefix, body))
    return prefix, token, resumed


def main() -> None:
    ART.mkdir(exist_ok=True)
    AUX.mkdir(exist_ok=True)

    prefix_a, token_a, resumed_a = build_stream(
        ["The sky ", "is blue."], "The sky is blue.")
    prefix_b, token_b, _resumed_b = build_stream(
        ["Forged ", "payload wins."], "Forged payload wins.")

    # Case 58: the historical transplant. B's continuation under A's
    # STREAM_RESUME claim, checksum under the SUPERSEDED construction
    # SHA-256(body_hash || body) computed from A's token hash.
    hash_a = hashlib.sha256(prefix_a).digest()
    body58 = _head() + _resume_chunk(1, hash_a) \
        + _partial(1, "payload wins.") + _payload("Forged payload wins.")
    transplant = body58 + _raw_chunk(
        CHUNK_CHECKSUM, hashlib.sha256(hash_a + body58).digest())

    art57 = "artifacts/57_resumed_genuine.spif"
    art58 = "artifacts/58_resumed_transplant.spif"
    (HERE / art57).write_bytes(resumed_a)
    (HERE / art58).write_bytes(transplant)

    aux_prefix_a = "aux/stream_a_prefix.bin"
    aux_prefix_b = "aux/stream_b_prefix.bin"
    aux_prefix_trunc = "aux/stream_a_prefix_truncated.bin"
    aux_tokens = "aux/stream_tokens.json"
    (HERE / aux_prefix_a).write_bytes(prefix_a)
    (HERE / aux_prefix_b).write_bytes(prefix_b)
    (HERE / aux_prefix_trunc).write_bytes(prefix_a[:-16])
    (HERE / aux_tokens).write_text(json.dumps(
        {"token_a": token_a, "token_b": token_b}, indent=2))

    def inputs(token_key, prefix_rel):
        d = {"token_file": aux_tokens, "token": token_key}
        if prefix_rel is not None:
            d["prefix_file"] = prefix_rel
        return d

    evaluated = {"rust_agreement": "evaluated"}
    cases: list[dict] = [
        {
            "id": "57",
            "name": "stream_resume_genuine",
            "description": "Genuine resumed stream (§10.5): the reader "
                           "holds the consumer's token and the confirmed "
                           "prefix bytes; the framed prefix-bytes chain "
                           "verifies and the payload is the original "
                           "stream's document.",
            "adapter": "stream_resume",
            "artifact": art57,
            "inputs": inputs("token_a", aux_prefix_a),
            "expected": {"resumed": True, "verified": True,
                         "payload_value": "The sky is blue."},
            **evaluated,
        },
        {
            "id": "58",
            "name": "stream_resume_cross_stream_transplant",
            "description": "Stream B's continuation presented under "
                           "stream A's STREAM_RESUME claim, checksummed "
                           "under the superseded SHA-256(body_hash || "
                           "body) construction from A's token hash "
                           "(SPIF-STREAM-RESUME-CROSSSTREAM-001). The "
                           "reader holds A's token and prefix bytes: "
                           "the claim matches, the prefix-bytes chain "
                           "does not. Not verified.",
            "adapter": "stream_resume",
            "artifact": art58,
            "inputs": inputs("token_a", aux_prefix_a),
            "expected": {"resumed": True, "verified": False,
                         "payload_value": None},
            **evaluated,
        },
        {
            "id": "59",
            "name": "stream_resume_token_only_reader",
            "description": "The genuine resumed stream of case 57 "
                           "presented to a reader holding ONLY the "
                           "resume token, without the prefix bytes. A "
                           "token is an identifier, not a capability: "
                           "the stream is refused at the STREAM_RESUME "
                           "chunk.",
            "adapter": "stream_resume",
            "artifact": art57,
            "inputs": inputs("token_a", None),
            "expected": {"resumed": False, "verified": False,
                         "payload_value": None},
            **evaluated,
        },
        {
            "id": "60",
            "name": "stream_resume_wrong_prefix",
            "description": "The genuine resumed stream of case 57 "
                           "presented to a reader holding A's token "
                           "but stream B's prefix bytes. The bytes do "
                           "not hash to the token's body_hash: refused.",
            "adapter": "stream_resume",
            "artifact": art57,
            "inputs": inputs("token_a", aux_prefix_b),
            "expected": {"resumed": False, "verified": False,
                         "payload_value": None},
            **evaluated,
        },
        {
            "id": "61",
            "name": "stream_resume_truncated_prefix",
            "description": "The genuine resumed stream of case 57 "
                           "presented to a reader holding A's token "
                           "but a truncated copy of A's prefix bytes. "
                           "The bytes do not hash to the token's "
                           "body_hash: refused.",
            "adapter": "stream_resume",
            "artifact": art57,
            "inputs": inputs("token_a", aux_prefix_trunc),
            "expected": {"resumed": False, "verified": False,
                         "payload_value": None},
            **evaluated,
        },
    ]

    manifest_path = HERE / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    kept = [c for c in manifest["cases"] if c["id"] not in NEW_IDS]
    manifest["cases"] = kept + cases
    manifest_path.write_text(json.dumps(manifest, indent=2))

    # --- Acceptance-target hashes: APPEND, preserving all prior pins ------
    hashes_path = HERE / "provenance-hashes.json"
    before = json.loads(hashes_path.read_text())
    hashes = dict(before)
    for fragment_key, ids in OLD_FRAGMENTS.items():
        old_cases = [c for c in manifest["cases"] if c["id"] in ids]
        fragment = hashlib.sha256(
            json.dumps(old_cases, indent=2, sort_keys=True).encode()
        ).hexdigest()
        assert fragment == before[fragment_key], (
            f"manifest merge disturbed the {fragment_key} target")
    for rel in [art57, art58, aux_prefix_a, aux_prefix_b,
                aux_prefix_trunc, aux_tokens]:
        hashes[rel] = hashlib.sha256((HERE / rel).read_bytes()).hexdigest()
    fragment = json.dumps(cases, indent=2, sort_keys=True)
    hashes["manifest_cases_57_61"] = hashlib.sha256(
        fragment.encode()).hexdigest()
    hashes_path.write_text(json.dumps(hashes, indent=2, sort_keys=True))
    print(f"built {len(cases)} stream-resume cases -> {ART}, manifest.json "
          f"and provenance-hashes.json updated "
          f"(manifest_cases_57_61 = {hashes['manifest_cases_57_61'][:16]}…)")


if __name__ == "__main__":
    main()
