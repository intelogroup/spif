"""Agent provenance profile for SPIF documents (SPEC §7.11).

Implements the draft amendment in ``docs/PROVENANCE-PROFILE.md``: a run
record is a hash-chained sequence of signed events, one event per SPIF
document (the §7.9.6 carriage), chained by each event's ``prev`` field
naming the ``artifact_digest`` of the preceding event document.

Layers:

- **Identity (§7.11.2).** A three-tier cert hierarchy — org/user key
  certifies agent keys, an agent key certifies subagent keys via
  delegation. A certificate is a signed record binding a subject
  signer id to a scope statement, a budget, and an expiry.
  Certificates issued by hybrid signers use the §7.10 bound
  construction over the certificate body.

- **Issuance (§7.11.4).** :func:`issue_delegation` produces A's signed
  delegation event (the delegation certificate); :func:`sign_receipt`
  produces B's countersigned receipt. Hybrid issuance goes through
  the bound construction ONLY — this module deliberately exposes no
  unbound hybrid issuance path, per §7.11.4 ("new signers MUST NOT
  issue unbound hybrid delegations"). Legacy unbound fixtures are
  built with the low-level :mod:`spif.pq_hybrid` writers, exactly as
  the conformance kit's own builders do.

- **Verification (§7.11.6).** :func:`verify_chain` assesses a run
  record event by event and reports a per-link status for every
  delegation and segment plus one aggregate chain status, using the
  §7.7 taxonomy and §7.10.2 aggregation precedence (INVALID >
  UNVERIFIABLE > UNBOUND > VALID; REVOKED, when a document-level
  revocation applies, ranks between INVALID and UNVERIFIABLE).
  Per-document trust/signature fields come from the trust layer
  (:func:`spif.trust.verify_artifact`), with the consumer's entry
  pins applied per document: a pin matching a document's signer lifts
  that document's §7.10.2 binding cap, exactly as §7.11.6 specifies.

Profile decisions where the draft amendment leaves the mechanics to
the implementation:

- The receipt is an event of type ``delegation_receipt`` (the draft
  names the certificate's type, ``delegation``, but no type string
  for the receipt event).
- An event document that is UNSIGNED or whose record is malformed
  makes its link (and the chain) INVALID: an unattributable event
  cannot carry provenance weight. A REVOKED document reports REVOKED
  at link level.
- Signer<->agent binding (§7.11.1, §7.11.6): an event's ``agent``
  is the acting agent's signer id, so the event document's single
  signature entry must BE that signer (under the §7.9.1 identity
  rule). Issuance enforces this (:func:`sign_event` refuses a
  mismatched key); verification enforces it too — an event whose
  entry signer differs from its claimed ``agent`` is INVALID,
  however sound its cryptography, because every identity
  comparison in §7.11.6 reads the ``agent`` field and a payload
  field is attacker-controlled until it is bound to the key that
  actually signed. (The governance verifier binds actor<->signer
  the same way.) Delegation check 3 therefore tests the receipt's
  entry signer — "its signer is the certificate's delegate"
  (§7.11.6) — not the receipt's ``agent`` field.
- Certificate expiry is carried, not gated: §7.11.6 forbids gating
  any verdict in the section on a clock reading.
- Scope and budget are attestations (§7.11.4, open question 3 as
  settled for v1): a segment exceeding its delegation's budget or
  scope is reported in the link's ``scope_findings`` as evidence and
  NEVER changes the link's status.
- A foreign delegation link (delegate under a different org chain)
  whose delegate chain is named by no pin is UNVERIFIABLE; the
  delegation checks are still evaluated and recorded in the link's
  reasons. The foreign override applies AFTER the link's components
  are aggregated: any INVALID component — a check 2, 3, or 4
  failure, or an INVALID certificate or receipt document — keeps
  the link INVALID. Only a link whose components are all
  non-INVALID is demoted to UNVERIFIABLE.
- Checkpoint-seal time anchoring (§7.8) is reported per seal in the
  chain report's ``anchors`` — evidence on the same footing as
  ``scope_findings``: an anchor state NEVER changes a link status
  or the chain status (§7.8: a failed or absent anchor is not a
  trust failure of the artifact; §7.11.6: no verdict in the section
  gates on a clock reading). States: ``anchored`` (a TIMESTAMP
  chunk's countersignature verifies over the seal's digest, and the
  authority is among the consumer's TSA pins when pins are
  supplied), ``unanchored`` (no TIMESTAMP chunk), ``anchor_invalid``
  (a chunk is present but malformed, or its countersignature does
  not verify over the seal's digest), and ``unverified`` (the
  countersignature verifies but the consumer's TSA pins name other
  authorities, or the authority is not a self-describing key so the
  countersignature cannot be checked at all).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .crypto import sign_document
from .format import (
    CHUNK_CHECKSUM,
    CHUNK_TIMESTAMP,
    MAGIC,
    NODE_CONCEPT,
    cbor_deterministic,
)
from .pq_hybrid import (
    BOUND_HYBRID_ALGORITHM,
    HYBRID_ALGORITHM,
    HybridKeyPair,
    bound_signing_transcript,
    hybrid_sign_message,
    hybrid_verify_message,
    resolve_signer_keys,
    sign_document_hybrid_bound,
    signer_matches_pin,
)
from .reader import SPIFReader, _iter_chunks
from .trust import (
    artifact_digest,
    attach_timestamp,
    create_timestamp_anchor,
    extract_timestamp,
    verify_artifact,
)
from .types import Node, Provenance, SPIFDocument

__all__ = [
    "PROFILE_NAME",
    "EVENT_TYPES",
    "ATTESTATION_LEVELS",
    "AgentKey",
    "Certificate",
    "issue_certificate",
    "verify_certificate",
    "ProvenanceEvent",
    "build_event_document",
    "event_from_document",
    "sign_event",
    "task_state_digest",
    "issue_delegation",
    "sign_receipt",
    "LinkReport",
    "AnchorReport",
    "ChainReport",
    "verify_chain",
    "ANCHOR_STATES",
    "anchor_checkpoint_seal",
]

PROFILE_NAME = "spif-agent-provenance-v1"

EVENT_TYPES: tuple[str, ...] = (
    "run_start",
    "model_segment_start",
    "model_segment_end",
    "delegation",
    "delegation_receipt",
    "tool_call",
    "tool_result",
    "approval",
    "checkpoint_seal",
    "run_end",
)

ATTESTATION_LEVELS: tuple[str, ...] = ("self", "orchestrator", "provider")

_CLASSICAL = "ed25519"
_HYBRID_ALGORITHMS = (HYBRID_ALGORITHM, BOUND_HYBRID_ALGORITHM)

#: §7.10.2 aggregation precedence (§7.11.6), worst last. REVOKED sits
#: between INVALID and UNVERIFIABLE: a revocation retracts a document
#: that would otherwise report VALID or UNBOUND (§7.10.2), so it must
#: outrank the cap but not a cryptographic failure.
_PRECEDENCE = {"VALID": 0, "UNBOUND": 1, "UNVERIFIABLE": 2,
               "REVOKED": 3, "INVALID": 4}


def _worst(*statuses: str) -> str:
    return max(statuses, key=lambda s: _PRECEDENCE[s])


def _b64decode_or_none(text: Any) -> bytes | None:
    if not isinstance(text, str):
        return None
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def _material_of(
    signer_id: str, known_keys: dict[str, str] | None = None
) -> bytes | None:
    """The raw key material a signer id resolves to (self-describing
    form, or caller-provisioned ``known_keys``); None when nothing
    usable resolves."""
    candidates: list[str] = []
    if known_keys and signer_id in known_keys:
        candidates.append(known_keys[signer_id])
    candidates.append(signer_id)
    for text in candidates:
        raw = _b64decode_or_none(text)
        if raw is not None and len(raw) in (32, 1952, 1984):
            return raw
    return None


def _ids_match(
    a: str, b: str, known_keys: dict[str, str] | None = None
) -> bool:
    """Signer-id identity: exact string equality, or equality of the
    resolved key material (the §7.9.1 identity rule)."""
    if a == b:
        return True
    ma, mb = _material_of(a, known_keys), _material_of(b, known_keys)
    return ma is not None and mb is not None and ma == mb


def _set_matches(
    signer_id: str,
    pins: Iterable[str] | None,
    known_keys: dict[str, str] | None = None,
) -> bool:
    return any(_ids_match(signer_id, pin, known_keys) for pin in pins or ())


# ---------------------------------------------------------------------------
# Agent keys
# ---------------------------------------------------------------------------

@dataclass
class AgentKey:
    """One agent signer's key material and its issuance construction.

    A hybrid key signs with the §7.10 bound construction; a classical
    key with ``"ed25519"``. There is no unbound-hybrid AgentKey: the
    profile's issuance helpers cannot produce the legacy construction
    (§7.11.4).
    """

    signer_id: str
    ed_private_key: Ed25519PrivateKey
    ml_public_key: bytes | None = None
    ml_secret_key: bytes | None = None

    @property
    def algorithm(self) -> str:
        if self.ml_public_key is not None:
            return BOUND_HYBRID_ALGORITHM
        return _CLASSICAL

    @property
    def ed_public_bytes(self) -> bytes:
        return self.ed_private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )

    @classmethod
    def hybrid(cls, keypair: HybridKeyPair) -> "AgentKey":
        return cls(
            signer_id=keypair.signer_id,
            ed_private_key=keypair.ed_private_key,
            ml_public_key=keypair.ml_public_key,
            ml_secret_key=keypair.ml_secret_key,
        )

    @classmethod
    def classical(cls, private_key: Ed25519PrivateKey) -> "AgentKey":
        signer_id = base64.b64encode(
            private_key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw
            )
        ).decode("ascii")
        return cls(signer_id=signer_id, ed_private_key=private_key)

    def sign_document(self, doc: SPIFDocument) -> bytes:
        if self.ml_public_key is not None:
            assert self.ml_secret_key is not None
            return sign_document_hybrid_bound(
                doc,
                self.ed_private_key,
                self.ml_secret_key,
                self.ml_public_key,
                signer_id=self.signer_id,
            )
        return sign_document(doc, self.ed_private_key, self.signer_id)


# ---------------------------------------------------------------------------
# Certificates (§7.11.2)
# ---------------------------------------------------------------------------

@dataclass
class Certificate:
    """A §7.11.2 certificate: binds a subject signer id to a scope
    statement, budget, and expiry, signed by its issuer."""

    subject: str
    issuer: str
    algorithm: str            # the SUBJECT's signing algorithm
    issuer_algorithm: str     # the ISSUER's signing algorithm
    scope: dict = field(default_factory=dict)
    budget: dict = field(default_factory=dict)
    expires_ms: int = 0
    signature: bytes = b""

    def unsigned_dict(self) -> dict:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "algorithm": self.algorithm,
            "issuer_algorithm": self.issuer_algorithm,
            "scope": self.scope,
            "budget": self.budget,
            "expires_ms": self.expires_ms,
        }

    def signing_bytes(self) -> bytes:
        return cbor_deterministic(self.unsigned_dict())

    def to_dict(self) -> dict:
        d = self.unsigned_dict()
        d["signature"] = self.signature
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Certificate":
        if not isinstance(d, dict):
            raise ValueError("certificate must be a map")
        try:
            sig = d.get("signature", b"")
            if isinstance(sig, (bytearray, memoryview)):
                sig = bytes(sig)
            if not isinstance(sig, bytes):
                raise ValueError("certificate signature must be bytes")
            return cls(
                subject=d["subject"],
                issuer=d["issuer"],
                algorithm=d["algorithm"],
                issuer_algorithm=d["issuer_algorithm"],
                scope=d.get("scope") or {},
                budget=d.get("budget") or {},
                expires_ms=d.get("expires_ms") or 0,
                signature=sig,
            )
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed certificate") from exc


def _sign_with(
    key: AgentKey, algorithm: str, body: bytes
) -> bytes:
    """Sign ``body`` under an explicit construction. Only the bound
    hybrid and classical constructions are issuable here; the unbound
    hybrid construction is refused (§7.11.4)."""
    if algorithm == _CLASSICAL:
        if key.ml_public_key is not None:
            raise ValueError("classical signing requires a classical key")
        return key.ed_private_key.sign(body)
    if algorithm == BOUND_HYBRID_ALGORITHM:
        if key.ml_public_key is None or key.ml_secret_key is None:
            raise ValueError("bound hybrid signing requires a hybrid key")
        transcript = bound_signing_transcript(
            key.ed_public_bytes, key.ml_public_key, body
        )
        return hybrid_sign_message(
            key.ed_private_key, key.ml_secret_key, transcript
        )
    raise ValueError(
        f"construction {algorithm!r} is not issuable by the provenance "
        "profile (unbound hybrid issuance is refused, §7.11.4)"
    )


def issue_certificate(
    issuer: AgentKey,
    subject: str,
    subject_algorithm: str,
    *,
    scope: dict | None = None,
    budget: dict | None = None,
    expires_ms: int = 0,
) -> Certificate:
    """Issue a §7.11.2 certificate for ``subject``, signed by
    ``issuer`` under the issuer's own construction (bound hybrid or
    classical)."""
    cert = Certificate(
        subject=subject,
        issuer=issuer.signer_id,
        algorithm=subject_algorithm,
        issuer_algorithm=issuer.algorithm,
        scope=dict(scope or {}),
        budget=dict(budget or {}),
        expires_ms=expires_ms,
    )
    cert.signature = _sign_with(issuer, issuer.algorithm, cert.signing_bytes())
    return cert


def verify_certificate(
    cert: Certificate,
    *,
    known_keys: dict[str, str] | None = None,
    entry_pins: Iterable[str] | None = None,
) -> str:
    """Assess one certificate's issuer signature:
    "valid" | "invalid" | "unverifiable" | "unbound".

    The unbound hybrid construction caps at "unbound" unless a
    consumer entry pin matches the issuer (§7.10.2, applied to
    certificate signatures by §7.11.4's signing-construction rule).
    """
    body = cert.signing_bytes()
    if cert.issuer_algorithm == _CLASSICAL:
        material = _material_of(cert.issuer, known_keys)
        if material is None or len(material) != 32:
            return "unverifiable"
        try:
            Ed25519PublicKey.from_public_bytes(material).verify(
                cert.signature, body
            )
        except Exception:
            return "invalid"
        return "valid"
    if cert.issuer_algorithm in _HYBRID_ALGORITHMS:
        keys = resolve_signer_keys(
            cert.issuer_algorithm, cert.issuer, known_keys
        )
        if keys is None or keys[0] is None or keys[1] is None:
            return "unverifiable"
        ed_pk, ml_pk = keys
        if cert.issuer_algorithm == BOUND_HYBRID_ALGORITHM:
            message = bound_signing_transcript(ed_pk, ml_pk, body)
        else:
            message = body
        if not hybrid_verify_message(ed_pk, ml_pk, message, cert.signature):
            return "invalid"
        if cert.issuer_algorithm == HYBRID_ALGORITHM and not _set_matches(
            cert.issuer, entry_pins, known_keys
        ):
            return "unbound"
        return "valid"
    return "unverifiable"


# ---------------------------------------------------------------------------
# Events (§7.11.1)
# ---------------------------------------------------------------------------

_RESERVED_FIELDS = frozenset({
    "profile", "event_type", "event_id", "run_id", "timestamp_ms",
    "agent", "prev", "cert_chain", "payload_refs", "signer_id",
})


@dataclass
class ProvenanceEvent:
    """One §7.11.1 event record, carried as a single concept node."""

    event_type: str
    event_id: str
    run_id: str
    timestamp_ms: int
    agent: str
    prev: str | None = None
    cert_chain: list[Certificate] = field(default_factory=list)
    payload_refs: list[str] = field(default_factory=list)
    fields: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.event_type not in EVENT_TYPES:
            raise ValueError(f"Unsupported event_type: {self.event_type!r}")
        for name, value in (("event_id", self.event_id),
                            ("run_id", self.run_id),
                            ("agent", self.agent)):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must not be empty")
        if not isinstance(self.timestamp_ms, int) or self.timestamp_ms < 0:
            raise ValueError("timestamp_ms must be a non-negative integer")
        clash = _RESERVED_FIELDS & set(self.fields)
        if clash:
            raise ValueError(
                f"event fields collide with reserved keys: {sorted(clash)}"
            )

    def to_node(self) -> Node:
        value: dict[str, Any] = {
            "profile": PROFILE_NAME,
            "event_type": self.event_type,
            "event_id": self.event_id,
            "run_id": self.run_id,
            "timestamp_ms": self.timestamp_ms,
            "agent": self.agent,
            "cert_chain": [c.to_dict() for c in self.cert_chain],
            "payload_refs": list(self.payload_refs),
        }
        if self.prev is not None:
            value["prev"] = self.prev
        value.update(self.fields)
        return Node(id=self.event_id, type=NODE_CONCEPT, value=value)

    @classmethod
    def from_node(cls, node: Node) -> "ProvenanceEvent":
        if not isinstance(node, Node) or node.type != NODE_CONCEPT:
            raise ValueError("node must be a provenance concept node")
        value = node.value
        if not isinstance(value, dict) or value.get("profile") != PROFILE_NAME:
            raise ValueError("node does not contain the provenance profile")
        try:
            cert_chain = [
                Certificate.from_dict(c)
                for c in value.get("cert_chain") or []
            ]
            fields = {
                k: v for k, v in value.items()
                if k not in _RESERVED_FIELDS and k != "profile"
            }
            event = cls(
                event_type=value["event_type"],
                event_id=value["event_id"],
                run_id=value["run_id"],
                timestamp_ms=value["timestamp_ms"],
                agent=value["agent"],
                prev=value.get("prev"),
                cert_chain=cert_chain,
                payload_refs=list(value.get("payload_refs") or []),
                fields=fields,
            )
        except (KeyError, TypeError) as exc:
            raise ValueError("malformed provenance event node") from exc
        if event.event_id != node.id:
            raise ValueError("event_id must match node.id")
        return event


def build_event_document(event: ProvenanceEvent) -> SPIFDocument:
    """Build an unsigned SPIF document containing one provenance event."""
    if not isinstance(event, ProvenanceEvent):
        raise TypeError("event must be a ProvenanceEvent")
    return SPIFDocument(
        payload=[event.to_node()],
        provenance=Provenance(
            source_model=event.agent,
            timestamp_ms=event.timestamp_ms,
        ),
    )


def event_from_document(doc: SPIFDocument) -> ProvenanceEvent:
    """Extract the single provenance event from a SPIF document."""
    if not isinstance(doc, SPIFDocument) or len(doc.payload) != 1:
        raise ValueError("document must contain exactly one provenance event node")
    return ProvenanceEvent.from_node(doc.payload[0])


def sign_event(event: ProvenanceEvent, key: AgentKey) -> bytes:
    """Sign one event with its agent's key — bound hybrid or classical,
    per the key. There is no unbound hybrid path (§7.11.4)."""
    if not _ids_match(event.agent, key.signer_id):
        raise ValueError("event.agent must be the signing key's signer id")
    return key.sign_document(build_event_document(event))


def task_state_digest(task_state: Any) -> str:
    """SHA-256 hex over the canonical CBOR of the exact task state
    (§7.11.4)."""
    return hashlib.sha256(cbor_deterministic(task_state)).hexdigest()


# ---------------------------------------------------------------------------
# Delegation issuance (§7.11.4)
# ---------------------------------------------------------------------------

def issue_delegation(
    delegator: AgentKey,
    *,
    event_id: str,
    run_id: str,
    timestamp_ms: int,
    prev: str | None,
    delegate: str,
    delegate_algorithm: str,
    delegate_model: dict,
    task_state: Any,
    scope: dict | None = None,
    budget: dict | None = None,
    authority: dict | None = None,
    cert_chain: Iterable[Certificate] = (),
) -> bytes:
    """Issue A's signed delegation event (the delegation certificate)
    binding B's key, B's model identity, and the digest of the exact
    task state handed to B. Hybrid delegators sign with the bound
    construction; there is no unbound issuance path."""
    event = ProvenanceEvent(
        event_type="delegation",
        event_id=event_id,
        run_id=run_id,
        timestamp_ms=timestamp_ms,
        agent=delegator.signer_id,
        prev=prev,
        cert_chain=list(cert_chain),
        fields={
            "delegate": {"signer": delegate, "algorithm": delegate_algorithm},
            "delegate_model": dict(delegate_model),
            "task_state_digest": task_state_digest(task_state),
            "scope": dict(scope or {}),
            "budget": dict(budget or {}),
            "authority": dict(authority or {}),
        },
    )
    return sign_event(event, delegator)


def sign_receipt(
    delegate_key: AgentKey,
    *,
    event_id: str,
    run_id: str,
    timestamp_ms: int,
    prev: str | None,
    delegation_artifact: bytes,
    received_task_state_digest: str,
    cert_chain: Iterable[Certificate] = (),
) -> bytes:
    """B's countersigned receipt over a delegation: carries the
    delegation event's artifact_digest and the task_state_digest of
    the state B actually received (§7.11.4)."""
    event = ProvenanceEvent(
        event_type="delegation_receipt",
        event_id=event_id,
        run_id=run_id,
        timestamp_ms=timestamp_ms,
        agent=delegate_key.signer_id,
        prev=prev,
        cert_chain=list(cert_chain),
        fields={
            "delegation_digest": artifact_digest(delegation_artifact),
            "task_state_digest": received_task_state_digest,
        },
    )
    return sign_event(event, delegate_key)


# ---------------------------------------------------------------------------
# Checkpoint-seal anchoring (§7.8 / §7.11.6 Time)
# ---------------------------------------------------------------------------

def anchor_checkpoint_seal(
    seal_artifact: bytes,
    tsa_private_key: Ed25519PrivateKey,
    *,
    authority: str | None = None,
    time_ms: int | None = None,
) -> bytes:
    """Attach a §7.8 TIMESTAMP anchor to a checkpoint_seal artifact:
    the TSA countersigns the seal's ``artifact_digest`` (stable under
    post-signature attachment, §7.7), and the anchor is embedded as
    the document's TIMESTAMP chunk. Returns the anchored artifact
    bytes. ``authority`` defaults to the self-describing form (the
    base64 raw TSA public key, §6.13)."""
    try:
        doc = SPIFReader().decode(seal_artifact)
        event = event_from_document(doc)
    except Exception as exc:
        raise ValueError(
            "artifact is not a provenance event document"
        ) from exc
    if event.event_type != "checkpoint_seal":
        raise ValueError(
            "only a checkpoint_seal event can be anchored "
            f"(got {event.event_type!r})"
        )
    anchor = create_timestamp_anchor(
        seal_artifact, tsa_private_key,
        authority=authority, time_ms=time_ms,
    )
    return attach_timestamp(seal_artifact, anchor)


def _anchor_token_body(digest: str, time_ms: int) -> bytes:
    """The §6.13 countersigned body: canonical CBOR of
    {"artifact_digest": <hex>, "time_ms": <uint64>} — the same body
    the trust layer signs and checks (spif.trust._timestamp_token_body)."""
    return cbor_deterministic(
        {"artifact_digest": digest, "time_ms": time_ms}
    )


def _timestamp_chunk_present(data: bytes) -> bool:
    """Whether the artifact physically carries a TIMESTAMP chunk
    (regardless of whether its payload parses) — the distinction
    between `unanchored` (absent) and `anchor_invalid` (present but
    malformed)."""
    try:
        for chunk_type, _payload in _iter_chunks(data, len(MAGIC) + 2):
            if chunk_type == CHUNK_CHECKSUM:
                break
            if chunk_type == CHUNK_TIMESTAMP:
                return True
    except Exception:
        pass
    return False


def _assess_anchor(
    data: bytes,
    digest: str,
    *,
    tsa_pins: list[str] | None,
    known_keys: dict[str, str] | None,
) -> tuple[str, str | None, int | None]:
    """(state, authority, time_ms) for one checkpoint_seal document's
    §7.8 anchor, per §7.11.6's anchor reporting. ``digest`` is the
    seal's artifact_digest — the digest the countersignature must
    bind, so a token issued over any other digest fails verification
    here exactly as in §7.8. Evidence only: the result never feeds a
    link or chain status."""
    if not _timestamp_chunk_present(data):
        return "unanchored", None, None
    anchor = extract_timestamp(data)
    if anchor is None:
        # Present but malformed or ambiguous (the strict extraction
        # discipline of §7.8's reader fails closed): the recorded
        # anchor is broken.
        return "anchor_invalid", None, None
    authority = anchor.authority if isinstance(
        anchor.authority, str) else None
    time_ms = anchor.time_ms if isinstance(anchor.time_ms, int) else None
    if authority is None or time_ms is None or not isinstance(
        anchor.token, (bytes, bytearray)
    ):
        return "anchor_invalid", authority, time_ms
    material = _b64decode_or_none(authority)
    if material is None or len(material) != 32:
        # Not a self-describing authority (§6.13): the
        # countersignature cannot be checked at all — §7.8's
        # `unverified`, carried into the profile.
        return "unverified", authority, time_ms
    try:
        Ed25519PublicKey.from_public_bytes(material).verify(
            bytes(anchor.token), _anchor_token_body(digest, time_ms)
        )
    except Exception:
        return "anchor_invalid", authority, time_ms
    if tsa_pins is not None and not _set_matches(
        authority, tsa_pins, known_keys
    ):
        # Cryptographically sound, but from a TSA this consumer has
        # not pinned: reported distinctly, never as `anchored`.
        return "unverified", authority, time_ms
    return "anchored", authority, time_ms


# ---------------------------------------------------------------------------
# Verification (§7.11.6)
# ---------------------------------------------------------------------------

@dataclass
class LinkReport:
    """The §7.11.6 per-link report for one delegation or segment."""

    kind: str                 # "delegation" | "segment"
    status: str               # §7.7 taxonomy status of the link
    event_index: int          # chain index of the link's defining event
    documents: list[dict] = field(default_factory=list)
    # Per underlying document, in chain order:
    # {"trust_status": ..., "signature_status": ...}
    reasons: list[str] = field(default_factory=list)
    attestation: str | None = None   # segments: the recorded level, verbatim
    model: dict | None = None        # segments: the recorded model identity
    scope_findings: list[dict] = field(default_factory=list)
    # §7.11.4/Q3 evidence: scope/budget exceedances. Findings NEVER
    # change the link's status.


#: §7.11.6 anchor states for a checkpoint_seal's §7.8 TIMESTAMP
#: anchor. Evidence only: a state NEVER changes a link or chain
#: status (see the module docstring).
ANCHOR_STATES: tuple[str, ...] = (
    "anchored", "unanchored", "anchor_invalid", "unverified",
)


@dataclass
class AnchorReport:
    """The §7.11.6 anchor report for one checkpoint_seal event: the
    seal's §7.8 TIMESTAMP anchor state, with the TSA identity and
    asserted time recorded as reported in the chunk."""

    event_index: int          # chain index of the checkpoint_seal
    state: str                # one of ANCHOR_STATES
    authority: str | None = None   # the TSA authority, as reported
    time_ms: int | None = None     # the TSA-asserted time, as reported


@dataclass
class ChainReport:
    """The §7.11.6 chain report: per-link statuses + one aggregate."""

    chain_status: str
    links: list[LinkReport] = field(default_factory=list)
    anchors: list[AnchorReport] = field(default_factory=list)
    # Per checkpoint_seal, in chain order (§7.11.6 anchor reporting).
    incomplete: bool = False  # no run_end: a finding, not a failure
    errors: list[str] = field(default_factory=list)


def _entry_signer(doc: SPIFDocument | None) -> str | None:
    """The signer id of a document's single signature entry, or None
    when the document does not carry exactly one entry (unsigned, or
    a multi-entry document — the profile's carriage is one event,
    one signer; cf. the governance verifier's missing_signature
    rule for its own event documents)."""
    if doc is None or doc.signature is None or doc.signatures:
        return None
    signer = doc.signature.signer
    return signer if isinstance(signer, str) and signer else None


def _doc_assessment(
    data: bytes,
    doc: SPIFDocument | None,
    *,
    entry_pins: Iterable[str] | None,
    known_keys: dict[str, str] | None,
    require_pq: bool | None,
) -> tuple[str, str]:
    """(trust_status, signature_status) for one event document, from
    the trust layer, with the consumer pin matching THIS document's
    signer applied as its entry pin (lifting the §7.10.2 cap for that
    document only, per §7.11.6)."""
    if doc is None:
        return "INVALID", "invalid"
    sig = doc.signature
    if sig is None:
        return "UNSIGNED", "unsigned"
    pin = None
    for candidate in entry_pins or ():
        if signer_matches_pin(sig.algorithm, sig.signer, candidate, known_keys):
            pin = candidate
            break
    report = verify_artifact(
        data,
        require_pq=require_pq,
        known_keys=known_keys,
        expected_signer=pin,
    )
    return report.trust_status, report.signature_status


def _link_status_from_doc(trust_status: str) -> str:
    """Map a document trust status onto the link-status axis. An
    UNSIGNED event document is INVALID at link level (see the module
    docstring); REVOKED stays REVOKED."""
    if trust_status == "UNSIGNED":
        return "INVALID"
    return trust_status


def _walk_cert_chain(
    event: ProvenanceEvent,
    *,
    pinning_set: Iterable[str] | None,
    entry_pins: Iterable[str] | None,
    known_keys: dict[str, str] | None,
) -> tuple[str, str | None]:
    """Assess an event signer's §7.11.2 cert chain: every certificate
    signature verifies, subjects link to issuers, and the chain
    terminates at a signer the consumer's pinning set names (the root
    principal, or the agent itself pinned directly).

    Returns (status, root_signer_id)."""
    chain = event.cert_chain
    if not chain:
        if _set_matches(event.agent, pinning_set, known_keys):
            return "valid", event.agent
        return "unverifiable", event.agent
    if not _ids_match(chain[0].subject, event.agent, known_keys):
        return "invalid", chain[-1].issuer
    status = "valid"
    for i, cert in enumerate(chain):
        cert_status = verify_certificate(
            cert, known_keys=known_keys, entry_pins=entry_pins
        )
        if cert_status == "invalid":
            return "invalid", chain[-1].issuer
        if cert_status == "unverifiable":
            status = "unverifiable"
        elif cert_status == "unbound" and status == "valid":
            status = "unbound"
        if i + 1 < len(chain) and not _ids_match(
            chain[i + 1].subject, cert.issuer, known_keys
        ):
            return "invalid", chain[-1].issuer
    root = chain[-1].issuer
    terminated = _set_matches(root, pinning_set, known_keys) or _set_matches(
        event.agent, pinning_set, known_keys
    )
    if not terminated:
        if status == "invalid":
            return "invalid", root
        return "unverifiable", root
    return status, root


def verify_chain(
    events: list[bytes],
    *,
    pinning_set: Iterable[str] | None = None,
    entry_pins: Iterable[str] | None = None,
    known_keys: dict[str, str] | None = None,
    require_pq: bool | None = None,
    tsa_pins: Iterable[str] | None = None,
    _disabled_checks: Iterable[str] = (),
) -> ChainReport:
    """Verify a §7.11 run record (a list of event artifact bytes, in
    chain order) and report per-link statuses plus the aggregate
    chain status.

    ``pinning_set`` is the consumer's §7.11.2 acceptance rule: the
    principals and agents whose chains it accepts. ``entry_pins`` are
    the §7.10.2 signer pins, applied per document (a pin matching a
    document's signer lifts that document's binding cap). ``require_pq``
    is the §7.9.2 gate selection, passed through to the trust layer
    (default: the PQ-required policy). ``tsa_pins``, when supplied,
    are the consumer's pinned TSA authorities for §7.11.6 anchor
    reporting: a seal whose anchor's authority matches none of them
    reports `unverified` instead of `anchored` (evidence only — anchor
    states never affect any status).

    ``_disabled_checks`` is a test hook naming delegation checks to
    skip ("check1".."check4"); it exists so the conformance tamper
    vectors can be mutation-checked, and is not part of the profile.
    """
    disabled = set(_disabled_checks)
    pinning_set = list(pinning_set or ())
    entry_pins = list(entry_pins or ())
    tsa_pin_list = None if tsa_pins is None else list(tsa_pins)
    errors: list[str] = []
    links: list[LinkReport] = []

    # --- Parse and assess every event document -------------------------
    docs: list[SPIFDocument | None] = []
    parsed: list[ProvenanceEvent | None] = []
    doc_status: list[tuple[str, str]] = []
    digests: list[str] = []
    for i, data in enumerate(events):
        digests.append(artifact_digest(data))
        try:
            doc: SPIFDocument | None = SPIFReader().decode(data)
        except Exception as exc:
            doc = None
            errors.append(f"event {i}: undecodable document ({exc})")
        docs.append(doc)
        event: ProvenanceEvent | None = None
        if doc is not None:
            try:
                event = event_from_document(doc)
            except ValueError as exc:
                errors.append(f"event {i}: {exc}")
        parsed.append(event)
        doc_status.append(
            _doc_assessment(
                data, doc,
                entry_pins=entry_pins, known_keys=known_keys,
                require_pq=require_pq,
            )
        )

    # --- Signer<->agent binding (§7.11.1, §7.11.6) ----------------------
    # Every identity comparison below reads payload fields (above
    # all `agent`); a payload field is attacker-controlled until it
    # is bound to the key that actually signed the document.
    signer_bound: list[bool] = []
    for i, event in enumerate(parsed):
        entry_signer = _entry_signer(docs[i])
        signer_bound.append(
            event is not None
            and entry_signer is not None
            and _ids_match(event.agent, entry_signer, known_keys)
        )

    def event_status(i: int) -> str:
        if parsed[i] is None:
            return "INVALID"
        if not signer_bound[i]:
            return "INVALID"
        return _link_status_from_doc(doc_status[i][0])

    # --- Checkpoint-seal anchors (§7.11.6 Time: evidence only) ----------
    anchors: list[AnchorReport] = []
    for i, event in enumerate(parsed):
        if event is not None and event.event_type == "checkpoint_seal":
            state, authority, time_ms = _assess_anchor(
                events[i], digests[i],
                tsa_pins=tsa_pin_list, known_keys=known_keys,
            )
            anchors.append(AnchorReport(
                event_index=i, state=state,
                authority=authority, time_ms=time_ms,
            ))

    # --- Chain continuity (§7.11.6) ------------------------------------
    chain_broken = False
    if not events:
        errors.append("empty chain")
        chain_broken = True
    for i, event in enumerate(parsed):
        if event is None:
            chain_broken = True
            continue
        if i == 0:
            if event.event_type != "run_start" or event.prev is not None:
                errors.append(
                    "event 0: chain must open with run_start carrying "
                    "no prev"
                )
                chain_broken = True
        else:
            if event.prev != digests[i - 1]:
                errors.append(
                    f"event {i}: prev does not name the preceding "
                    "event's artifact_digest (gap or reordering)"
                )
                chain_broken = True
            if parsed[0] is not None and event.run_id != parsed[0].run_id:
                errors.append(f"event {i}: run_id changes mid-chain")
                chain_broken = True
        if event.event_type == "checkpoint_seal":
            if event.fields.get("covers") != event.prev:
                errors.append(
                    f"event {i}: checkpoint_seal does not cover the "
                    "chain head at its position"
                )
                chain_broken = True

    incomplete = not any(
        e is not None and e.event_type == "run_end" for e in parsed
    )

    # --- Authority contexts ----------------------------------------------
    # authority[i] = (status, root) for event i's signer chain, where
    # the signer carries its own §7.11.2 chain; delegation-derived
    # authority is resolved through the delegation links below.
    authority: dict[int, tuple[str, str | None]] = {}
    for i, event in enumerate(parsed):
        if event is not None and event.cert_chain:
            authority[i] = _walk_cert_chain(
                event,
                pinning_set=pinning_set, entry_pins=entry_pins,
                known_keys=known_keys,
            )

    def cert_side_status(i: int) -> tuple[str, str | None, list[str]]:
        """Check 1's authority half for the delegation at index i:
        the delegator's cert chain, or the delegation that certified
        the delegator (authority derived from an earlier link)."""
        event = parsed[i]
        assert event is not None
        if event.cert_chain:
            status, root = authority[i]
            return status, root, []
        # Authority via an earlier delegation naming this agent as
        # delegate: reuse that delegation's delegator root. The
        # deriving delegation must itself be signer-bound — authority
        # recorded by an event whose signer is not its claimed agent
        # certifies no one.
        for j, other in enumerate(parsed):
            if (
                other is not None
                and other.event_type == "delegation"
                and j < i
                and signer_bound[j]
                and _ids_match(
                    str(other.fields.get("delegate", {}).get("signer", "")),
                    event.agent, known_keys,
                )
            ):
                status_j, root_j, _ = cert_side_status(j)
                return status_j, root_j, []
        return "unverifiable", None, [
            "delegator carries no cert chain and no earlier delegation "
            "certifies it"
        ]

    # --- Delegation links --------------------------------------------------
    delegation_links: dict[int, LinkReport] = {}
    first_segment_of: dict[int, int] = {}  # delegation idx -> segment idx
    for i, event in enumerate(parsed):
        if event is None or event.event_type != "delegation":
            continue
        cert_digest = digests[i]
        reasons: list[str] = []
        components: list[str] = []
        cert_trust, cert_sig = doc_status[i]
        components.append(_link_status_from_doc(cert_trust))
        if cert_trust in ("INVALID", "UNSIGNED"):
            reasons.append("certificate document does not verify")
        if not signer_bound[i]:
            components.append("INVALID")
            reasons.append(
                "binding: certificate signer is not the delegation "
                "event's agent"
            )
        delegate_field = event.fields.get("delegate") or {}
        delegate_signer = delegate_field.get("signer", "")
        task_digest = event.fields.get("task_state_digest", "")
        delegate_model = event.fields.get("delegate_model") or {}

        # Check 1 (authority half).
        auth_status, root, auth_reasons = cert_side_status(i)
        reasons.extend(auth_reasons)
        if "check1" not in disabled:
            components.append(
                {"valid": "VALID", "unbound": "UNBOUND",
                 "unverifiable": "UNVERIFIABLE",
                 "invalid": "INVALID"}[auth_status]
            )
            if auth_status == "invalid":
                reasons.append("certificate cert chain does not verify")

        authority_field = event.fields.get("authority") or {}
        org_root = authority_field.get("org", root)
        delegate_org = authority_field.get("delegate_org", org_root)
        foreign = not _ids_match(
            str(delegate_org), str(org_root), known_keys
        )
        foreign_unpinned = foreign and not _set_matches(
            str(delegate_org), pinning_set, known_keys
        )

        # Receipt: the first later receipt event naming this delegation.
        receipt_idx: int | None = None
        for j in range(i + 1, len(parsed)):
            other = parsed[j]
            if (
                other is not None
                and other.event_type == "delegation_receipt"
                and other.fields.get("delegation_digest") == cert_digest
            ):
                receipt_idx = j
                break

        documents = [
            {"trust_status": cert_trust, "signature_status": cert_sig}
        ]
        if receipt_idx is None:
            if "check2" not in disabled:
                components.append("INVALID")
                reasons.append("check 2: no receipt for this delegation")
        else:
            receipt = parsed[receipt_idx]
            assert receipt is not None
            r_trust, r_sig = doc_status[receipt_idx]
            documents.append(
                {"trust_status": r_trust, "signature_status": r_sig}
            )
            components.append(_link_status_from_doc(r_trust))
            if not signer_bound[receipt_idx]:
                components.append("INVALID")
                reasons.append(
                    "binding: receipt signer is not the receipt "
                    "event's agent"
                )
            if "check2" not in disabled:
                if receipt.fields.get("task_state_digest") != task_digest:
                    components.append("INVALID")
                    reasons.append(
                        "check 2: receipt task_state_digest does not "
                        "equal the certificate's"
                    )
            if "check3" not in disabled:
                # §7.11.6 check 3 as written: "its signer is the
                # certificate's delegate" — the receipt document's
                # signature-entry signer, not its `agent` field.
                receipt_signer = _entry_signer(docs[receipt_idx])
                if receipt_signer is None or not _ids_match(
                    receipt_signer, str(delegate_signer), known_keys
                ):
                    components.append("INVALID")
                    reasons.append(
                        "check 3: receipt signer is not the "
                        "certificate's delegate"
                    )

        # First segment attributed to the delegate under this delegation.
        segment_idx: int | None = None
        for j in range(i + 1, len(parsed)):
            other = parsed[j]
            if (
                other is not None
                and other.event_type == "model_segment_start"
                and other.fields.get("authorized_by") == cert_digest
            ):
                segment_idx = j
                break
        if segment_idx is not None:
            first_segment_of[i] = segment_idx
            if "check4" not in disabled:
                segment = parsed[segment_idx]
                assert segment is not None
                if segment.fields.get("task_state_digest") != task_digest:
                    components.append("INVALID")
                    reasons.append(
                        "check 4: first segment's task_state_digest "
                        "does not equal the certificate's"
                    )
                seg_model = {
                    k: segment.fields.get(k)
                    for k in ("provider", "model_id", "model_version")
                }
                cert_model = {
                    k: delegate_model.get(k)
                    for k in ("provider", "model_id", "model_version")
                }
                if seg_model != cert_model:
                    components.append("INVALID")
                    reasons.append(
                        "check 4: first segment's model identity "
                        "differs from the certificate's delegate_model"
                    )

        status = _worst(*components) if components else "VALID"
        if foreign_unpinned and status != "INVALID":
            # §7.11.6: an unpinned foreign chain cannot be checked to
            # a verdict — UNVERIFIABLE, not INVALID. The override
            # applies after the worst-of aggregation above, so any
            # INVALID component (a check 2/3/4 failure, or an INVALID
            # certificate or receipt document) keeps the link INVALID.
            status = "UNVERIFIABLE"
            reasons.append(
                "foreign delegation chain is named by no consumer pin"
            )

        # Scope/budget evidence (Q3: findings, never failures).
        findings: list[dict] = []
        budget = event.fields.get("budget") or {}
        scope = event.fields.get("scope") or {}
        ceiling = budget.get("spend_ceiling")
        allowed_tools = scope.get("tools")
        for j, other in enumerate(parsed):
            if (
                other is not None
                and other.event_type == "model_segment_start"
                and other.fields.get("authorized_by") == cert_digest
            ):
                seg_id = other.fields.get("segment_id")
                for end in parsed:
                    if (
                        end is not None
                        and end.event_type == "model_segment_end"
                        and end.fields.get("segment_id") == seg_id
                    ):
                        cost = end.fields.get("cost")
                        if (
                            ceiling is not None
                            and isinstance(cost, (int, float))
                            and cost > ceiling
                        ):
                            findings.append({
                                "kind": "budget_exceeded",
                                "segment_id": seg_id,
                                "cost": cost,
                                "spend_ceiling": ceiling,
                            })
                        used = end.fields.get("tools_used")
                        if allowed_tools is not None and isinstance(
                            used, list
                        ):
                            extra = [t for t in used
                                     if t not in allowed_tools]
                            if extra:
                                findings.append({
                                    "kind": "scope_exceeded",
                                    "segment_id": seg_id,
                                    "tools_used": extra,
                                })

        link = LinkReport(
            kind="delegation",
            status=status,
            event_index=i,
            documents=documents,
            reasons=reasons,
            scope_findings=findings,
        )
        delegation_links[i] = link
        links.append(link)

    # --- Segment links ------------------------------------------------------
    segment_link_by_event: dict[int, LinkReport] = {}
    for i, event in enumerate(parsed):
        if event is None or event.event_type != "model_segment_start":
            continue
        reasons = []
        status = event_status(i)
        authorized_by = event.fields.get("authorized_by")
        authorizing = None
        for j, other in enumerate(parsed):
            if other is not None and digests[j] == authorized_by:
                authorizing = j
                break
        if authorizing is not None and parsed[authorizing] is not None:
            auth_event = parsed[authorizing]
            assert auth_event is not None
            if auth_event.event_type == "delegation":
                entry_signer = _entry_signer(docs[i])
                if entry_signer is None or not _ids_match(
                    entry_signer,
                    str((auth_event.fields.get("delegate") or {}).get(
                        "signer", "")),
                    known_keys,
                ):
                    status = "INVALID"
                    reasons.append(
                        "segment signer is not the authorizing "
                        "delegation's delegate"
                    )
                elif (
                    delegation_links[authorizing].status == "UNVERIFIABLE"
                ):
                    # The segment's authority chain itself cannot be
                    # checked to a verdict (§7.11.6 cross-org rule).
                    status = _worst(status, "UNVERIFIABLE")
                    reasons.append(
                        "authorizing delegation is UNVERIFIABLE"
                    )
            elif auth_event.event_type == "run_start":
                if event.cert_chain:
                    auth_status, _root = authority.get(
                        i, ("unverifiable", None)
                    )
                    mapped = {"valid": "VALID", "unbound": "UNBOUND",
                              "unverifiable": "UNVERIFIABLE",
                              "invalid": "INVALID"}[auth_status]
                    status = _worst(status, mapped)
        # Check 4 failures land on the segment link too (§7.11.6 model
        # claims: the segment does not match its handoff).
        for d_idx, s_idx in first_segment_of.items():
            if s_idx == i and "check4" not in disabled:
                d_event = parsed[d_idx]
                assert d_event is not None
                if (
                    event.fields.get("task_state_digest")
                    != d_event.fields.get("task_state_digest")
                ):
                    status = "INVALID"
                    reasons.append(
                        "check 4: segment task_state_digest does not "
                        "match its authorizing delegation"
                    )
                d_model = d_event.fields.get("delegate_model") or {}
                if any(
                    event.fields.get(k) != d_model.get(k)
                    for k in ("provider", "model_id", "model_version")
                ):
                    status = "INVALID"
                    reasons.append(
                        "check 4: segment model identity differs from "
                        "its authorizing delegation"
                    )
        trust, sig = doc_status[i]
        link = LinkReport(
            kind="segment",
            status=status,
            event_index=i,
            documents=[{"trust_status": trust, "signature_status": sig}],
            reasons=reasons,
            attestation=event.fields.get("attestation"),
            model={
                k: event.fields.get(k)
                for k in ("provider", "model_id", "model_version")
            },
        )
        segment_link_by_event[i] = link
        links.append(link)

    links.sort(key=lambda link: link.event_index)

    # --- Aggregate (§7.11.6 / §7.10.2 precedence) ---------------------------
    aggregate = "VALID"
    for link in links:
        aggregate = _worst(aggregate, link.status)
    link_events = set(delegation_links) | set(segment_link_by_event)
    for i in range(len(parsed)):
        if i not in link_events:
            aggregate = _worst(aggregate, event_status(i))
    if chain_broken:
        aggregate = "INVALID"

    return ChainReport(
        chain_status=aggregate,
        links=links,
        anchors=anchors,
        incomplete=incomplete,
        errors=errors,
    )
