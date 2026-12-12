"""
SPIF v1.3 trust layer — revocation statements, timestamp anchors, and the
verification report.

Implements SPEC §7.7 (revocation), §7.8 (timestamp anchoring), and §8.1
(cross-document resolution policy). v1.4 adds the SPEC §7.9.2 gate modes
for PQ-bearing signature entries (``require_pq``) and hybrid-signed
revocation statements (§7.9.4, via create_revocation_hybrid). Everything
here is offline by construction: no function in this module performs
network I/O. Revocations arrive embedded in the artifact (REVOCATION
chunk, 0x0B) or out-of-band in a revocation-list file the caller
supplies; cross-document references resolve only from a caller-supplied
local bundle.

Trust statuses (distinct from raw signature validity):

    VALID        signature valid, no valid revocation applies
    REVOKED      signature cryptographically valid, but a valid
                 signer-issued revocation applies — never reported as
                 VALID, never conflated with INVALID
    INVALID      a present signature fails, or the checksum fails
    UNSIGNED     no signature present
    UNVERIFIABLE a signature is present under an algorithm or key this
                 verifier cannot check
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import struct
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .format import (
    MAGIC, CHUNK_REVOCATION, CHUNK_TIMESTAMP, CHUNK_CHECKSUM,
    cbor_deterministic,
)
from .pq_hybrid import (
    BOUND_HYBRID_ALGORITHM,
    HYBRID_ALGORITHM,
    PQ_ONLY_ALGORITHM,
    assess_pq_entry,
    hybrid_sign_message,
    hybrid_signer_id,
    signer_matches_pin,
)
from .reader import (
    SPIFReader, SPIFError, SPIFChecksumError,
    _cbor_load, _find_first_auth_chunk_offset, _iter_chunks,
)
from .types import RevocationStatement, TimestampAnchor, SPIFDocument

_CHUNK_STRUCT = struct.Struct(">BI")

REASON_CODES = frozenset({"compromised", "retracted", "superseded", "other"})

TRUST_VALID = "VALID"
TRUST_INVALID = "INVALID"
TRUST_REVOKED = "REVOKED"
TRUST_UNSIGNED = "UNSIGNED"
TRUST_UNVERIFIABLE = "UNVERIFIABLE"
#: SPEC §7.10: signatures cryptographically valid, but at least one
#: entry uses the unbound hybrid construction and no consumer pin
#: vouches for its key pairing.
TRUST_UNBOUND = "UNBOUND"

TS_VERIFIED = "verified"
TS_UNVERIFIED = "unverified"
TS_ABSENT = "absent"


# ---------------------------------------------------------------------------
# Artifact identity
# ---------------------------------------------------------------------------

def signing_body_of(data: bytes) -> bytes:
    """The byte range covered by the artifact's signature(s).

    All bytes before the first SIGNATURE/MULTISIG chunk; for an unsigned
    document, all bytes before the CHECKSUM chunk. Stable under
    post-signature chunk attachment (REVOCATION / TIMESTAMP) and checksum
    recomputation.
    """
    auth_offset = _find_first_auth_chunk_offset(data)
    if auth_offset is not None:
        return data[:auth_offset]
    offset = len(MAGIC) + 2
    while offset < len(data):
        if offset + 5 > len(data):
            break
        chunk_type, _length = _CHUNK_STRUCT.unpack_from(data, offset)
        if chunk_type == CHUNK_CHECKSUM:
            return data[:offset]
        offset += 5 + _length
    return data


def artifact_digest(data: bytes) -> str:
    """SHA-256 hex of the signing body — the digest revocations bind (SPEC §7.7)."""
    return hashlib.sha256(signing_body_of(data)).hexdigest()


def _pubkey_b64(key: Ed25519PublicKey) -> str:
    return base64.b64encode(
        key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")


def _pubkey_from_b64(text: str) -> Ed25519PublicKey | None:
    """Parse a base64 raw ed25519 public key; None if `text` is not one.

    Every caller of this helper verifies against the returned key, so
    weak (small-order) keys resolve to None here: they are never
    legitimate signers, and cofactored verification can accept
    forgeries under them (see crypto.is_weak_ed25519_public_key)."""
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) != 32:
        return None
    from .crypto import is_weak_ed25519_public_key
    if is_weak_ed25519_public_key(raw):
        return None
    return Ed25519PublicKey.from_public_bytes(raw)


# ---------------------------------------------------------------------------
# Revocation statements
# ---------------------------------------------------------------------------

def _statement_signing_bytes(stmt: RevocationStatement) -> bytes:
    return cbor_deterministic(stmt.unsigned_dict())


def create_revocation(
    artifact: bytes,
    private_key: Ed25519PrivateKey,
    *,
    reason: str = "retracted",
    signer_id: str | None = None,
    issued_ms: int | None = None,
) -> RevocationStatement:
    """Create a signed revocation statement for `artifact` (raw SPIF bytes).

    `signer_id` defaults to the base64 raw public key — the self-describing
    signer form used by crypto.sign_document(). Pass the artifact's
    Signature.signer value when it differs (e.g. a URL signer id whose key
    this is). The statement only takes effect if `signer_id` is one of the
    artifact's signers and the signature verifies under that signer's key.
    """
    if reason not in REASON_CODES:
        raise ValueError(
            f"reason must be one of {sorted(REASON_CODES)}, got {reason!r}"
        )
    if signer_id is None:
        signer_id = _pubkey_b64(private_key.public_key())
    stmt = RevocationStatement(
        artifact_digest=artifact_digest(artifact),
        signer=signer_id,
        issued_ms=issued_ms if issued_ms is not None else int(time.time() * 1000),
        reason=reason,
        signature=b"",
    )
    stmt.signature = private_key.sign(_statement_signing_bytes(stmt))
    return stmt


def _resolve_signer_key(
    signer_id: str,
    known_keys: dict[str, str] | None,
) -> Ed25519PublicKey | None:
    """Resolve a signer id to its public key: caller-supplied map first,
    then the self-describing form (the id itself is a base64 raw key)."""
    if known_keys and signer_id in known_keys:
        return _pubkey_from_b64(known_keys[signer_id])
    return _pubkey_from_b64(signer_id)


def statement_is_authoritative(
    stmt: RevocationStatement,
    artifact_signer_ids: set[str],
    known_keys: dict[str, str] | None = None,
    signer_algorithms: dict[str, str] | None = None,
) -> bool:
    """True iff the statement was issued by one of the artifact's signers
    and its signature verifies under that signer's key.

    The statement is signed with the signer's own algorithm (SPEC
    §7.9.4): ``signer_algorithms`` maps signer id -> the algorithm of
    that signer's artifact entry. A hybrid signer's statement must pass
    the full hybrid assessment (both components); an ed25519-only
    statement offered for a hybrid signer fails it and is a forgery.
    Without ``signer_algorithms`` every signer is treated as ed25519
    (the v1.3 behaviour).
    """
    if not isinstance(stmt.signer, str) or stmt.signer not in artifact_signer_ids:
        return False
    algorithm = (signer_algorithms or {}).get(stmt.signer, "ed25519")
    if algorithm == BOUND_HYBRID_ALGORITHM:
        # §7.10.2 statement scope: statements have no bound form — a
        # bound signer's statement uses the unbound hybrid
        # construction, so it is assessed as one.
        algorithm = HYBRID_ALGORITHM
    if algorithm in (HYBRID_ALGORITHM, PQ_ONLY_ALGORITHM):
        return assess_pq_entry(
            algorithm,
            stmt.signer,
            stmt.signature,
            _statement_signing_bytes(stmt),
            require_pq=True,
            known_keys=known_keys,
            binding_policy=False,
        ).status == "valid"
    key = _resolve_signer_key(stmt.signer, known_keys)
    if key is None:
        return False
    try:
        key.verify(stmt.signature, _statement_signing_bytes(stmt))
    except InvalidSignature:
        return False
    except Exception:
        return False
    return True


def create_revocation_hybrid(
    artifact: bytes,
    ed25519_private_key: Ed25519PrivateKey,
    ml_dsa_secret_key: bytes,
    ml_dsa_public_key: bytes,
    *,
    reason: str = "retracted",
    signer_id: str | None = None,
    issued_ms: int | None = None,
) -> RevocationStatement:
    """Create a revocation statement signed by a HYBRID signer (SPEC
    §7.9.4): the statement signature is the concatenated hybrid
    signature over the same canonical-CBOR statement body an ed25519
    statement uses.

    `signer_id` defaults to the §7.9.1 self-describing hybrid form —
    pass the artifact's Signature.signer value when it differs. The
    statement only takes effect if `signer_id` is one of the artifact's
    signers and BOTH signature components verify.
    """
    if reason not in REASON_CODES:
        raise ValueError(
            f"reason must be one of {sorted(REASON_CODES)}, got {reason!r}"
        )
    if signer_id is None:
        ed_public_bytes = ed25519_private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        signer_id = hybrid_signer_id(ed_public_bytes, ml_dsa_public_key)
    stmt = RevocationStatement(
        artifact_digest=artifact_digest(artifact),
        signer=signer_id,
        issued_ms=issued_ms if issued_ms is not None else int(time.time() * 1000),
        reason=reason,
        signature=b"",
    )
    stmt.signature = hybrid_sign_message(
        ed25519_private_key, ml_dsa_secret_key, _statement_signing_bytes(stmt)
    )
    return stmt


def save_revocation_list(statements: list[RevocationStatement], path: str | Path) -> None:
    """Write statements as a distributable revocation-list file (JSON).

    Format: {"revocations": [<statement>, ...]} with signatures
    base64-encoded. This is the out-of-band distribution format of SPEC
    §7.7 — distinct from the legacy key-revocation list consumed by
    crypto.load_revocation_list(), which lists bare signer ids.
    """
    payload = {"revocations": [s.to_json_dict() for s in statements]}
    Path(path).write_text(json.dumps(payload, indent=2))


def load_revocation_statements(path: str | Path) -> list[RevocationStatement]:
    """Load statements from a revocation-list file written by
    save_revocation_list(). Returns an empty list if the file is absent."""
    p = Path(path)
    if not p.exists():
        return []
    data = json.loads(p.read_text())
    return [RevocationStatement.from_json_dict(d) for d in data.get("revocations", [])]


# ---------------------------------------------------------------------------
# Post-signature chunk attach / extract (REVOCATION now; TIMESTAMP in §7.8)
# ---------------------------------------------------------------------------

def _chunk_bytes(chunk_type: int, payload: bytes) -> bytes:
    return _CHUNK_STRUCT.pack(chunk_type, len(payload)) + payload


def attach_chunk(data: bytes, chunk_type: int, payload: bytes) -> bytes:
    """Insert or replace a post-signature chunk before CHECKSUM and
    recompute the checksum. The signing body is untouched, so existing
    signatures remain valid."""
    offset = len(MAGIC) + 2
    parts: list[bytes] = [data[:offset]]
    inserted = False
    while offset < len(data):
        if offset + 5 > len(data):
            raise ValueError("truncated chunk header")
        ctype, length = _CHUNK_STRUCT.unpack_from(data, offset)
        chunk = data[offset: offset + 5 + length]
        if ctype == CHUNK_CHECKSUM:
            if not inserted:
                parts.append(_chunk_bytes(chunk_type, payload))
                inserted = True
            break
        if ctype == chunk_type:
            if not inserted:
                parts.append(_chunk_bytes(chunk_type, payload))
                inserted = True
            # drop any duplicate of the same chunk type
        else:
            parts.append(chunk)
        offset += 5 + length
    else:
        raise ValueError("no CHECKSUM chunk found")
    body = b"".join(parts)
    return body + _chunk_bytes(CHUNK_CHECKSUM, hashlib.sha256(body).digest())


def attach_revocations(data: bytes, statements: list[RevocationStatement]) -> bytes:
    """Return a copy of the artifact with `statements` embedded in its
    REVOCATION chunk (replacing any existing one)."""
    existing = extract_revocations(data)
    merged = existing + [s for s in statements if s not in existing]
    payload = cbor_deterministic([s.to_cbor_dict() for s in merged])
    return attach_chunk(data, CHUNK_REVOCATION, payload)


def extract_revocations(data: bytes) -> list[RevocationStatement]:
    """Statements embedded in the artifact's REVOCATION chunk (raw scan —
    does not require the document to decode cleanly).

    The chunk payload decodes through the reader's strict discipline
    (_cbor_load): duplicate map keys and trailing bytes are ambiguity,
    and ambiguous bytes yield no statements here just as the document
    reader rejects them (SPIF-TRUST-CBOR-AMBIGUITY-001). A second
    REVOCATION chunk likewise makes the embedded set ambiguous — the
    reader rejects duplicate chunks outright — so extraction fails
    closed instead of merging both chunks."""
    out: list[RevocationStatement] = []
    seen = False
    try:
        for chunk_type, chunk_data in _iter_chunks(data, len(MAGIC) + 2):
            if chunk_type == CHUNK_CHECKSUM:
                break
            if chunk_type == CHUNK_REVOCATION:
                if seen:
                    return []
                seen = True
                raw = _cbor_load(chunk_data, "REVOCATION")
                if isinstance(raw, list):
                    out.extend(RevocationStatement.from_cbor_dict(d) for d in raw)
    except Exception:
        return out
    return out


# ---------------------------------------------------------------------------
# Timestamp anchors (SPEC §6.13 / §7.8)
# ---------------------------------------------------------------------------

def _timestamp_token_body(digest: str, time_ms: int) -> bytes:
    return cbor_deterministic(
        {"artifact_digest": digest, "time_ms": time_ms}
    )


def create_timestamp_anchor(
    artifact: bytes,
    tsa_private_key: Ed25519PrivateKey,
    *,
    authority: str | None = None,
    time_ms: int | None = None,
) -> TimestampAnchor:
    """Create a TSA countersignature anchor for `artifact` (raw SPIF bytes).

    `authority` defaults to the base64 raw public key of the TSA key (the
    self-describing form). The token countersigns (artifact_digest,
    time_ms) — testable end-to-end with a locally generated TSA key; no
    network protocol is involved (SPEC §7.8).
    """
    if authority is None:
        authority = _pubkey_b64(tsa_private_key.public_key())
    t = time_ms if time_ms is not None else int(time.time() * 1000)
    token = tsa_private_key.sign(_timestamp_token_body(artifact_digest(artifact), t))
    return TimestampAnchor(authority=authority, time_ms=t, token=token)


def attach_timestamp(data: bytes, anchor: TimestampAnchor) -> bytes:
    """Return a copy of the artifact with `anchor` embedded in its
    TIMESTAMP chunk (replacing any existing one)."""
    payload = cbor_deterministic(anchor.to_cbor_dict())
    return attach_chunk(data, CHUNK_TIMESTAMP, payload)


def extract_timestamp(data: bytes) -> TimestampAnchor | None:
    """The artifact's embedded TIMESTAMP anchor, or None (raw scan).

    Same strict discipline as extract_revocations: the payload decodes
    via _cbor_load (duplicate keys / trailing bytes yield no anchor),
    and a second TIMESTAMP chunk fails closed instead of first-win —
    the document reader rejects duplicate chunks outright
    (SPIF-TRUST-CBOR-AMBIGUITY-001)."""
    anchor: TimestampAnchor | None = None
    seen = False
    try:
        for chunk_type, chunk_data in _iter_chunks(data, len(MAGIC) + 2):
            if chunk_type == CHUNK_CHECKSUM:
                break
            if chunk_type == CHUNK_TIMESTAMP:
                if seen:
                    return None
                seen = True
                raw = _cbor_load(chunk_data, "TIMESTAMP")
                if isinstance(raw, dict):
                    anchor = TimestampAnchor.from_cbor_dict(raw)
    except Exception:
        return None
    return anchor


# ---------------------------------------------------------------------------
# Verification report
# ---------------------------------------------------------------------------

@dataclass
class ReferenceResolution:
    ref: str                 # the NodeRef string as it appears in the document
    kind: str                # "local" | "cross-document"
    status: str              # "local" | "resolved" | "unresolved"
    content_id: str = ""     # cross-document only
    node_id: str = ""        # cross-document only


@dataclass
class VerificationReport:
    signature_status: str    # "valid" | "invalid" | "unsigned" | "unverifiable"
    trust_status: str        # VALID | INVALID | REVOKED | UNSIGNED | UNVERIFIABLE | UNBOUND
    timestamp_status: str    # "verified" | "unverified" | "absent"
    artifact_digest: str
    content_id: str = ""
    signers: list[str] = field(default_factory=list)
    # Structured verdict contract (the §7.9.2 gate table as data, so a
    # consumer gates on fields instead of prose):
    gate_mode: str = "classical"  # the gate mode actually applied:
    #                               "classical" | "require_pq"
    legs_verified: list[dict] = field(default_factory=list)
    # One entry per signature, in document order:
    # {"signer": str, "algorithm": str,
    #  "legs": {"ed25519" | "ml-dsa-65": "verified" | "failed" |
    #           "not-checked" | "unsupported"}}
    signer_trust: dict[str, str] = field(default_factory=dict)
    # signer id -> "pinned" (the key used was consumer-supplied via
    # known_keys) | "resolved" (the identity came from the document's
    # own self-describing resolution). VALID means the signature is
    # genuine; this field is what says whether the identity was pinned.
    revocations_applied: list[RevocationStatement] = field(default_factory=list)
    forged_revocations: int = 0
    references: list[ReferenceResolution] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def unresolved_references(self) -> list[ReferenceResolution]:
        return [r for r in self.references if r.status == "unresolved"]


def _coerce_statements(items) -> tuple[list[RevocationStatement], int]:
    """Coerce out-of-band revocation entries to statements.

    Returns (statements, malformed_count). Every entry that is not a
    usable statement — a dict that fails conversion (missing fields,
    wrong types, bad base64) OR a non-dict, non-statement item (str,
    int, None, ...) — is malformed untrusted input: it is counted,
    never raised. The revocations feed is attacker-controllable data,
    so a bare TypeError escaping verify_artifact would hand the feed's
    supplier a crash primitive at the trust entry point
    (SPIF-INLINE-REVOCATION-TYPE-001).
    """
    out: list[RevocationStatement] = []
    malformed = 0
    for item in items or []:
        if isinstance(item, RevocationStatement):
            out.append(item)
        elif isinstance(item, dict):
            try:
                # JSON form carries a base64 signature; CBOR form raw bytes.
                if isinstance(item.get("signature"), str):
                    out.append(RevocationStatement.from_json_dict(item))
                else:
                    out.append(RevocationStatement.from_cbor_dict(item))
            except (KeyError, TypeError, ValueError):
                malformed += 1
        else:
            malformed += 1
    return out, malformed


def _load_revocation_file_tolerant(
    path: str | Path,
) -> tuple[list[RevocationStatement], int, str | None]:
    """Load a revocation-list file for verify_artifact(): never raises.

    Returns (statements, malformed_count, error). A file the caller
    explicitly supplied that is absent, unreadable, or the wrong shape
    yields an error string and no statements — verify_artifact treats
    that as a failed revocation source and never reports TRUST_VALID
    for it (SPIF-TRUST-REVOCATION-FILE-FAILOPEN-001). Individually
    malformed entries are counted so the report can surface them.
    """
    p = Path(path)
    if not p.exists():
        return [], 0, f"revocation file not found: {p}"
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        return [], 0, f"revocation file unreadable: {e}"
    entries = data.get("revocations") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        return [], 0, "revocation file malformed: expected {\"revocations\": [...]}"
    statements, malformed = [], 0
    for entry in entries:
        if not isinstance(entry, dict):
            malformed += 1
            continue
        try:
            statements.append(RevocationStatement.from_json_dict(entry))
        except (KeyError, TypeError, ValueError):
            malformed += 1
    return statements, malformed, None


def verify_artifact(
    data: bytes,
    *,
    revocations=None,
    revocation_file: str | Path | None = None,
    tsa_keys: dict[str, str] | None = None,
    bundle=None,
    known_keys: dict[str, str] | None = None,
    require_pq: bool | None = None,
    expected_signer: str | None = None,
    expected_signers: Iterable[str] | None = None,
    expected_algorithm: str | None = None,
) -> VerificationReport:
    """Verify an artifact end-to-end and report trust, not just signatures.

    Parameters
    ----------
    revocations : iterable of RevocationStatement/dict, optional
        Candidate revocation statements supplied out-of-band.
    revocation_file : path, optional
        A revocation-list file (see save_revocation_list()).
    tsa_keys : dict authority -> base64 raw public key, optional
        Pinned TSA keys for timestamp verification (SPEC §7.8).
    bundle : iterable of bytes or SPIFDocument, optional
        Local bundle for cross-document reference resolution (SPEC §8.1).
        Nothing is ever fetched.
    known_keys : dict signer_id -> base64 raw public key, optional
        Key resolution for non-self-describing (e.g. URL) signer ids.
        For a hybrid signer the value is the base64 concatenated key
        material of SPEC §7.9.1.
    require_pq : bool, optional
        SPEC §7.9.2 gate mode for PQ-bearing entries, tri-state.
        None (the default): the PQ-required policy — PQ-bearing
        entries are gated as under True, and a classical-only
        (ed25519) entry does NOT satisfy the policy: a genuine one is
        UNVERIFIABLE here (its signature is still checked — a bad one
        is INVALID). True: the §7.9.2 gate exactly as specified —
        both hybrid components must verify, PQ-only entries are
        ML-DSA-verified when key and backend are available, and a
        classical entry is verified classically. False: the classical
        opt-out — a hybrid entry is assessed by its ed25519 component
        and a PQ-only entry is UNVERIFIABLE ("invisible, not invalid").
    expected_signer, expected_algorithm : str, optional
        Consumer pins. When supplied, EVERY signature entry must match
        the pinned algorithm label and pinned signer (the codebase's
        signer-id identity; for a hybrid entry the pin covers both
        key components — see spif.pq_hybrid.signer_matches_pin). A
        mismatch is INVALID. With no pin supplied, no pin is applied.
    expected_signers : iterable of str, optional
        Consumer signer-SET pin: the artifact's full attested signer
        set must equal this set EXACTLY — every entry must match some
        pinned signer (same identity rule as ``expected_signer``) and
        every pinned signer must attest. A subset pin (an attesting
        signer is unpinned), a superset pin (a pinned signer did not
        attest), or any entry matching no pin is INVALID. This is the
        multisig form of the pin: a single ``expected_signer`` cannot
        express "exactly these two signers". When both
        ``expected_signer`` and ``expected_signers`` are supplied, BOTH
        are enforced and any mismatch is INVALID (fail closed). With
        neither supplied, no signer pin is applied.

    The report echoes the applied mode in ``gate_mode`` and carries the
    per-signature component outcomes in ``legs_verified`` plus each
    signer's trust basis (``signer_trust``: "pinned" vs "resolved"),
    so consumers gate on structured fields, not prose.
    """
    defaulted = require_pq is None
    effective_require_pq = True if defaulted else require_pq
    digest = artifact_digest(data)
    report = VerificationReport(
        signature_status="invalid",
        trust_status=TRUST_INVALID,
        timestamp_status=TS_ABSENT,
        artifact_digest=digest,
        gate_mode="require_pq" if effective_require_pq else "classical",
    )

    # --- Parse -------------------------------------------------------------
    try:
        doc = SPIFReader().decode(data)
    except SPIFChecksumError as e:
        report.errors.append(f"checksum: {e}")
        return report
    except SPIFError as e:
        report.errors.append(f"parse: {e}")
        return report
    report.content_id = doc.content_id()

    sigs = ([doc.signature] if doc.signature is not None else []) + list(doc.signatures)
    report.signers = [s.signer for s in sigs]
    signer_ids = set(report.signers)
    signer_algorithms = {s.signer: s.algorithm for s in sigs}

    # --- Signature validity -------------------------------------------------
    if not sigs:
        report.signature_status = "unsigned"
        report.trust_status = TRUST_UNSIGNED
    else:
        body = signing_body_of(data)
        any_invalid = False
        any_unverifiable = False
        any_unbound = False
        verified = 0
        for sig in sigs:
            # The identity was pinned iff the consumer supplied key
            # material for this signer id (known_keys takes precedence
            # in both resolution paths); otherwise it was resolved from
            # the document's own self-describing form.
            report.signer_trust[sig.signer] = (
                "pinned" if (known_keys and sig.signer in known_keys)
                else "resolved"
            )
            if (
                expected_algorithm is not None
                and sig.algorithm != expected_algorithm
            ):
                # Consumer algorithm pin: every entry must carry the
                # pinned label (a stripped/relabelled downgrade fails
                # here even though it is a genuine classical entry).
                report.legs_verified.append({
                    "signer": sig.signer,
                    "algorithm": sig.algorithm,
                    "legs": {},
                })
                report.errors.append(
                    f"algorithm pin mismatch: expected "
                    f"{expected_algorithm!r}, entry carries "
                    f"{sig.algorithm!r}"
                )
                any_invalid = True
                continue
            if sig.algorithm in (HYBRID_ALGORITHM, PQ_ONLY_ALGORITHM,
                                 BOUND_HYBRID_ALGORITHM):
                # SPEC §7.9.2 gate-mode assessment (v1.4); §7.10 for
                # the bound construction and the unbound cap. The
                # entry's pin for cap purposes is the singular pin, or
                # — when a signer SET is pinned and this entry matches
                # one of its members — that member (the set's exact
                # equality is enforced after the loop, as before).
                entry_pin = expected_signer
                if entry_pin is None and expected_signers is not None:
                    for pin in expected_signers:
                        if signer_matches_pin(
                            sig.algorithm, sig.signer, pin, known_keys
                        ):
                            entry_pin = pin
                            break
                assessment = assess_pq_entry(
                    sig.algorithm,
                    sig.signer,
                    sig.signature,
                    body,
                    require_pq=effective_require_pq,
                    known_keys=known_keys,
                    expected_signer=entry_pin,
                )
                report.legs_verified.append({
                    "signer": sig.signer,
                    "algorithm": sig.algorithm,
                    "legs": dict(assessment.legs),
                })
                if assessment.status == "valid":
                    verified += 1
                elif assessment.status == "unbound":
                    # Cryptographically valid; trust capped (§7.10).
                    verified += 1
                    any_unbound = True
                elif assessment.status == "invalid":
                    any_invalid = True
                else:
                    any_unverifiable = True
                    if effective_require_pq and assessment.detail:
                        report.errors.append(
                            f"PQ signature unverifiable: {assessment.detail}"
                        )
                continue
            if sig.algorithm != "ed25519":
                report.legs_verified.append({
                    "signer": sig.signer,
                    "algorithm": sig.algorithm,
                    "legs": {},
                })
                any_unverifiable = True
                continue
            if expected_signer is not None and not signer_matches_pin(
                sig.algorithm, sig.signer, expected_signer, known_keys
            ):
                report.legs_verified.append({
                    "signer": sig.signer,
                    "algorithm": sig.algorithm,
                    "legs": {"ed25519": "not-checked"},
                })
                report.errors.append(
                    "signer pin mismatch: entry signer does not match "
                    "the pinned signer"
                )
                any_invalid = True
                continue
            key = _resolve_signer_key(sig.signer, known_keys)
            if key is None:
                report.legs_verified.append({
                    "signer": sig.signer,
                    "algorithm": sig.algorithm,
                    "legs": {"ed25519": "not-checked"},
                })
                any_unverifiable = True
                continue
            try:
                key.verify(sig.signature, body)
                ed_outcome = "verified"
                if defaulted:
                    # PQ-required default policy: a classical-only
                    # entry is genuine but does not satisfy the
                    # policy — UNVERIFIABLE, never VALID (and a bad
                    # signature above is still INVALID).
                    any_unverifiable = True
                    report.errors.append(
                        "classical-only (ed25519) entry does not "
                        "satisfy the default PQ-required policy; "
                        "pass require_pq=False for the classical gate "
                        "or require_pq=True for the §7.9.2 gate"
                    )
                else:
                    verified += 1
            except InvalidSignature:
                any_invalid = True
                ed_outcome = "failed"
            except Exception:
                any_invalid = True
                ed_outcome = "failed"
            report.legs_verified.append({
                "signer": sig.signer,
                "algorithm": sig.algorithm,
                "legs": {"ed25519": ed_outcome},
            })
        if expected_signers is not None:
            # Signer-SET pin: the attested signer set must equal the
            # pinned set exactly (see the parameter docs). Checked
            # after the per-entry loop because exact-set equality is
            # a property of the whole attestation, not of any single
            # entry. Entries are matched to pins with the same
            # material rule as the singular pin, so a spliced entry
            # matches no genuine pin (and the victim's pin is left
            # unattested) — the round-2 splice fails here on both
            # directions of the comparison.
            pins = list(dict.fromkeys(expected_signers))
            matched_pins = {
                pin
                for pin in pins
                if any(
                    signer_matches_pin(sig.algorithm, sig.signer, pin, known_keys)
                    for sig in sigs
                )
            }
            for sig in sigs:
                if not any(
                    signer_matches_pin(sig.algorithm, sig.signer, pin, known_keys)
                    for pin in pins
                ):
                    report.errors.append(
                        "signer set pin mismatch: an attesting entry "
                        "is not in the expected signer set"
                    )
                    any_invalid = True
            if matched_pins != set(pins):
                report.errors.append(
                    "signer set pin mismatch: an expected signer did "
                    "not attest this artifact"
                )
                any_invalid = True
        if any_invalid:
            report.signature_status = "invalid"
            report.trust_status = TRUST_INVALID
        elif verified == len(sigs):
            report.signature_status = "valid"
            # §7.10 aggregation: INVALID > UNVERIFIABLE > UNBOUND >
            # VALID. signature_status stays the cryptographic axis —
            # capped entries' signatures DID verify.
            report.trust_status = TRUST_UNBOUND if any_unbound else TRUST_VALID
        else:
            report.signature_status = "unverifiable"
            report.trust_status = TRUST_UNVERIFIABLE

    # --- Revocations ---------------------------------------------------------
    supplied, malformed = _coerce_statements(revocations)
    candidates = list(doc.revocations) + supplied
    revocation_source_error: str | None = None
    if revocation_file is not None:
        file_stmts, file_malformed, file_error = _load_revocation_file_tolerant(
            revocation_file)
        candidates += file_stmts
        malformed += file_malformed
        if file_error is not None:
            report.errors.append(file_error)
            revocation_source_error = file_error
    if malformed:
        # Unparseable purported revocations: they can never apply, but
        # they are surfaced as forgeries seen (SPEC §7.7) plus a note.
        report.forged_revocations += malformed
        report.errors.append(
            f"ignored {malformed} malformed revocation statement(s)")
    # Identical statements (same signed fields + same signature) are one
    # statement however many times they are supplied: process each unique
    # statement once so duplicates cannot amplify verification cost or
    # inflate the forgery count.
    seen: set[bytes] = set()
    unique: list[RevocationStatement] = []
    for stmt in candidates:
        try:
            identity = _statement_signing_bytes(stmt) + b"|" + bytes(stmt.signature)
        except Exception:
            identity = None  # unencodable hand-built statement: never deduped
        if identity is not None:
            if identity in seen:
                continue
            seen.add(identity)
        unique.append(stmt)
    candidates = unique
    for stmt in candidates:
        if stmt.artifact_digest != digest:
            continue  # about a different artifact — not a forgery signal
        if statement_is_authoritative(
            stmt, signer_ids, known_keys, signer_algorithms
        ):
            if stmt not in report.revocations_applied:
                report.revocations_applied.append(stmt)
        else:
            report.forged_revocations += 1
    if report.revocations_applied and report.trust_status in (
        TRUST_VALID, TRUST_UNBOUND
    ):
        # A valid revocation retracts an unbound artifact exactly as
        # a valid one (§7.10.2).
        report.trust_status = TRUST_REVOKED
    if revocation_source_error is not None and report.trust_status in (
        TRUST_VALID, TRUST_UNBOUND
    ):
        # Fail closed: an explicitly supplied revocation source could
        # not be loaded, so "no revocation applies" was never actually
        # established — the artifact is UNVERIFIABLE, not VALID
        # (SPIF-TRUST-REVOCATION-FILE-FAILOPEN-001). Consumers gate on
        # this structured field, so an errors-list note alone is not
        # fail-closed.
        report.trust_status = TRUST_UNVERIFIABLE

    # --- Timestamp (SPEC §7.8) ------------------------------------------------
    report.timestamp_status = _timestamp_status(doc, digest, tsa_keys)

    # --- Cross-document references (SPEC §8.1) ---------------------------------
    report.references = _resolve_references(doc, bundle)

    return report


def _timestamp_status(doc: SPIFDocument, digest: str, tsa_keys) -> str:
    anchor = getattr(doc, "timestamp_anchor", None)
    if anchor is None:
        return TS_ABSENT
    if not isinstance(anchor.authority, str):
        return TS_UNVERIFIED
    if not tsa_keys or anchor.authority not in tsa_keys:
        return TS_UNVERIFIED
    key = _pubkey_from_b64(tsa_keys[anchor.authority])
    if key is None:
        return TS_UNVERIFIED
    try:
        key.verify(anchor.token, _timestamp_token_body(digest, anchor.time_ms))
    except Exception:
        return TS_UNVERIFIED
    return TS_VERIFIED


CROSS_DOC_PREFIX = "spif:sha256:"


def _resolve_references(doc: SPIFDocument, bundle) -> list[ReferenceResolution]:
    bundle_index: dict[str, SPIFDocument] = {}
    for item in bundle or []:
        try:
            bdoc = item if isinstance(item, SPIFDocument) else SPIFReader().decode(item)
        except SPIFError:
            continue  # an undecodable bundle entry resolves nothing
        bundle_index[bdoc.content_id()] = bdoc

    out: list[ReferenceResolution] = []
    for node in doc.payload:
        for ref in node.refs:
            text = ref.node_id
            if text.startswith(CROSS_DOC_PREFIX) and "#" in text:
                cid, _, node_id = text[len(CROSS_DOC_PREFIX):].partition("#")
                target = bundle_index.get(cid)
                if target is not None and any(n.id == node_id for n in target.payload):
                    status = "resolved"
                else:
                    status = "unresolved"
                out.append(ReferenceResolution(
                    ref=text, kind="cross-document", status=status,
                    content_id=cid, node_id=node_id,
                ))
            else:
                out.append(ReferenceResolution(ref=text, kind="local", status="local"))
    return out
