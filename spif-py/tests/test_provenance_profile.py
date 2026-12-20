"""§7.11 agent-provenance profile: issuance, verification, and the
mutation checks for the conformance tamper vectors (cases 40a, 40b,
41, 42 — each tamper case must stop being INVALID when its check is
disabled, proving the check is what catches it).
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from spif.pq_hybrid import (
    BOUND_HYBRID_ALGORITHM,
    HYBRID_ALGORITHM,
    generate_hybrid_keypair,
    pq_available,
    sign_document_hybrid,
)
from spif.provenance import (
    AgentKey,
    ProvenanceEvent,
    anchor_checkpoint_seal,
    build_event_document,
    issue_certificate,
    issue_delegation,
    sign_event,
    sign_receipt,
    task_state_digest,
    verify_chain,
)
from spif.trust import (
    artifact_digest,
    attach_timestamp,
    create_timestamp_anchor,
)
from spif.types import TimestampAnchor

pytestmark = pytest.mark.skipif(
    not pq_available(), reason="requires the ML-DSA-65 backend (pqcrypto)"
)

TS0 = 1_700_000_000_000
MODEL = {
    "provider": "prov-y",
    "model_id": "model-y",
    "model_version": "2",
    "attestation": "orchestrator",
}
TASK = {"task": "summarize", "document": "d1"}
DIGEST = task_state_digest(TASK)
ALTERED = task_state_digest({"task": "summarize", "document": "d1-TAMPERED"})


def _ed(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"spif-test-provenance:{label}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


P = AgentKey.hybrid(generate_hybrid_keypair(_ed("principal")))
A = AgentKey.hybrid(generate_hybrid_keypair(_ed("agent-a")))
B = AgentKey.hybrid(generate_hybrid_keypair(_ed("agent-b")))
C = AgentKey.hybrid(generate_hybrid_keypair(_ed("agent-c")))
CERT_A = issue_certificate(
    P, A.signer_id, A.algorithm,
    scope={"tools": ["read", "write"]}, budget={"spend_ceiling": 1000},
    expires_ms=TS0 + 86_400_000,
)
AUTHORITY = {"org": P.signer_id, "delegate_org": P.signer_id}
PINS = {"pinning_set": [P.signer_id]}


def _run_start(chain_prev=None):
    ev = ProvenanceEvent(
        event_type="run_start", event_id="e-run-start", run_id="run-t",
        timestamp_ms=TS0, agent=A.signer_id, cert_chain=[CERT_A],
        fields={"principal": P.signer_id, "scope": {"tools": ["read"]}},
    )
    return sign_event(ev, A)


def _delegation(prev, *, unbound=False):
    if unbound:
        ev = ProvenanceEvent(
            event_type="delegation", event_id="e-delegation",
            run_id="run-t", timestamp_ms=TS0 + 1, agent=A.signer_id,
            prev=prev, cert_chain=[CERT_A],
            fields={
                "delegate": {"signer": B.signer_id,
                             "algorithm": HYBRID_ALGORITHM},
                "delegate_model": MODEL,
                "task_state_digest": DIGEST,
                "scope": {"tools": ["read"]},
                "budget": {"spend_ceiling": 100},
                "authority": AUTHORITY,
            },
        )
        return sign_document_hybrid(
            build_event_document(ev), A.ed_private_key, A.ml_secret_key,
            A.ml_public_key, signer_id=A.signer_id,
        )
    return issue_delegation(
        A, event_id="e-delegation", run_id="run-t", timestamp_ms=TS0 + 1,
        prev=prev, delegate=B.signer_id, delegate_algorithm=B.algorithm,
        delegate_model=MODEL, task_state=TASK,
        scope={"tools": ["read"]}, budget={"spend_ceiling": 100},
        authority=AUTHORITY, cert_chain=[CERT_A],
    )


def _receipt(prev, delegation_bytes, *, signer=B, digest=DIGEST,
             unbound=False):
    if unbound:
        ev = ProvenanceEvent(
            event_type="delegation_receipt", event_id="e-receipt",
            run_id="run-t", timestamp_ms=TS0 + 2, agent=signer.signer_id,
            prev=prev,
            fields={
                "delegation_digest": artifact_digest(delegation_bytes),
                "task_state_digest": digest,
            },
        )
        return sign_document_hybrid(
            build_event_document(ev), signer.ed_private_key,
            signer.ml_secret_key, signer.ml_public_key,
            signer_id=signer.signer_id,
        )
    return sign_receipt(
        signer, event_id="e-receipt", run_id="run-t",
        timestamp_ms=TS0 + 2, prev=prev,
        delegation_artifact=delegation_bytes,
        received_task_state_digest=digest,
    )


def _segment(prev, authorized_by, *, digest=DIGEST, model=MODEL,
             signer=B, segment_id="s1", attestation=None):
    ev = ProvenanceEvent(
        event_type="model_segment_start", event_id=f"e-seg-{segment_id}",
        run_id="run-t", timestamp_ms=TS0 + 3, agent=signer.signer_id,
        prev=prev,
        fields={
            "segment_id": segment_id,
            "provider": model["provider"],
            "model_id": model["model_id"],
            "model_version": model["model_version"],
            "attestation": attestation or model["attestation"],
            "authorized_by": authorized_by,
            "task_state_digest": digest,
        },
    )
    return sign_event(ev, signer)


def _segment_end(prev, *, segment_id="s1", cost=0, tools=()):
    ev = ProvenanceEvent(
        event_type="model_segment_end", event_id=f"e-segend-{segment_id}",
        run_id="run-t", timestamp_ms=TS0 + 4, agent=B.signer_id, prev=prev,
        fields={"segment_id": segment_id, "cost": cost,
                "tools_used": list(tools)},
    )
    return sign_event(ev, B)


def _run_end(prev):
    ev = ProvenanceEvent(
        event_type="run_end", event_id="e-run-end", run_id="run-t",
        timestamp_ms=TS0 + 9, agent=A.signer_id, prev=prev,
        cert_chain=[CERT_A], fields={"status": "ok"},
    )
    return sign_event(ev, A)


def valid_chain(**segment_kw):
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _receipt(artifact_digest(cert), cert)
    seg = _segment(artifact_digest(rc), artifact_digest(cert), **segment_kw)
    end = _run_end(artifact_digest(seg))
    return [rs, cert, rc, seg, end]


def link(report, kind, n=0):
    return [l for l in report.links if l.kind == kind][n]


# ---------------------------------------------------------------------------
# Happy path and profile semantics
# ---------------------------------------------------------------------------

def test_valid_chain():
    report = verify_chain(valid_chain(), **PINS)
    assert report.chain_status == "VALID"
    assert not report.incomplete
    assert link(report, "delegation").status == "VALID"
    seg = link(report, "segment")
    assert seg.status == "VALID"
    assert seg.attestation == "orchestrator"  # reported as recorded


def test_issuance_is_bound_never_unbound():
    from spif.reader import SPIFReader

    cert = _delegation(artifact_digest(_run_start()))
    doc = SPIFReader().decode(cert)
    assert doc.signature is not None
    assert doc.signature.algorithm == BOUND_HYBRID_ALGORITHM


def test_attestation_reported_verbatim_never_upgraded():
    report = verify_chain(valid_chain(attestation="self"), **PINS)
    assert report.chain_status == "VALID"
    assert link(report, "segment").attestation == "self"


def test_incomplete_run_is_a_finding_not_a_failure():
    report = verify_chain(valid_chain()[:-1], **PINS)  # no run_end
    assert report.incomplete
    assert report.chain_status == "VALID"


def test_continuity_break_is_invalid():
    chain = valid_chain()
    chain[2], chain[3] = chain[3], chain[2]  # reorder receipt/segment
    report = verify_chain(chain, **PINS)
    assert report.chain_status == "INVALID"
    assert any("prev" in e for e in report.errors)


def test_checkpoint_seal_must_cover_head():
    rs = _run_start()
    seal = ProvenanceEvent(
        event_type="checkpoint_seal", event_id="e-seal", run_id="run-t",
        timestamp_ms=TS0 + 1, agent=A.signer_id,
        prev=artifact_digest(rs),
        cert_chain=[CERT_A],
        fields={"covers": "0" * 64},  # does not cover the head
    )
    bad = sign_event(seal, A)
    report = verify_chain([rs, bad], **PINS)
    assert report.chain_status == "INVALID"

    seal.fields["covers"] = artifact_digest(rs)
    good = sign_event(seal, A)
    report = verify_chain([rs, good], **PINS)
    assert report.chain_status == "VALID"


def test_budget_and_scope_exceedance_are_evidence_not_failure():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _receipt(artifact_digest(cert), cert)
    seg = _segment(artifact_digest(rc), artifact_digest(cert))
    seg_end = _segment_end(artifact_digest(seg), cost=150,
                           tools=["read", "exec"])
    end = _run_end(artifact_digest(seg_end))
    report = verify_chain([rs, cert, rc, seg, seg_end, end], **PINS)
    delegation = link(report, "delegation")
    assert report.chain_status == "VALID"  # Q3: attested-only in v1
    kinds = {f["kind"] for f in delegation.scope_findings}
    assert kinds == {"budget_exceeded", "scope_exceeded"}


def test_classical_chain_under_classical_gate():
    p = AgentKey.classical(_ed("p-classical"))
    a = AgentKey.classical(_ed("a-classical"))
    b = AgentKey.classical(_ed("b-classical"))
    cert_a = issue_certificate(p, a.signer_id, a.algorithm)
    rs_ev = ProvenanceEvent(
        event_type="run_start", event_id="e-rs", run_id="run-c",
        timestamp_ms=TS0, agent=a.signer_id, cert_chain=[cert_a],
        fields={"principal": p.signer_id, "scope": {}},
    )
    rs = sign_event(rs_ev, a)
    cert = issue_delegation(
        a, event_id="e-del", run_id="run-c", timestamp_ms=TS0 + 1,
        prev=artifact_digest(rs), delegate=b.signer_id,
        delegate_algorithm=b.algorithm, delegate_model=MODEL,
        task_state=TASK, scope={"tools": ["read"]},
        budget={"spend_ceiling": 100},
        authority={"org": p.signer_id, "delegate_org": p.signer_id},
        cert_chain=[cert_a],
    )
    rc = sign_receipt(
        b, event_id="e-rc", run_id="run-c", timestamp_ms=TS0 + 2,
        prev=artifact_digest(cert), delegation_artifact=cert,
        received_task_state_digest=DIGEST,
    )
    seg = _segment(artifact_digest(rc), artifact_digest(cert), signer=b)
    # _segment uses run-t ids/timestamps; rebuild with the classical run id
    seg_ev = ProvenanceEvent(
        event_type="model_segment_start", event_id="e-seg", run_id="run-c",
        timestamp_ms=TS0 + 3, agent=b.signer_id,
        prev=artifact_digest(rc),
        fields={
            "segment_id": "s1", "provider": MODEL["provider"],
            "model_id": MODEL["model_id"],
            "model_version": MODEL["model_version"],
            "attestation": "orchestrator",
            "authorized_by": artifact_digest(cert),
            "task_state_digest": DIGEST,
        },
    )
    seg = sign_event(seg_ev, b)
    chain = [rs, cert, rc, seg]
    report = verify_chain(chain, pinning_set=[p.signer_id],
                          require_pq=False)
    assert report.chain_status == "VALID"
    # Under the default PQ-required policy the classical documents are
    # genuine but do not satisfy the policy: UNVERIFIABLE, never VALID.
    report = verify_chain(chain, pinning_set=[p.signer_id])
    assert report.chain_status == "UNVERIFIABLE"


# ---------------------------------------------------------------------------
# Tamper vectors + mutation checks (gate: disabling the named check
# must make the tampered chain stop reporting INVALID)
# ---------------------------------------------------------------------------

def test_case40a_receipt_digest_mismatch_and_mutation():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _receipt(artifact_digest(cert), cert, digest=ALTERED)
    seg = _segment(artifact_digest(rc), artifact_digest(cert))
    end = _run_end(artifact_digest(seg))
    chain = [rs, cert, rc, seg, end]

    report = verify_chain(chain, **PINS)
    assert report.chain_status == "INVALID"
    delegation = link(report, "delegation")
    assert delegation.status == "INVALID"
    # The failure is the mismatch, not the cryptography.
    assert all(d["signature_status"] == "valid"
               for d in delegation.documents)
    assert link(report, "segment").status == "VALID"

    mutant = verify_chain(chain, _disabled_checks={"check2"}, **PINS)
    assert mutant.chain_status == "VALID"


def test_case40b_segment_digest_mismatch_and_mutation():
    chain = valid_chain(digest=ALTERED)
    report = verify_chain(chain, **PINS)
    assert report.chain_status == "INVALID"
    assert link(report, "delegation").status == "INVALID"
    assert link(report, "segment").status == "INVALID"

    mutant = verify_chain(chain, _disabled_checks={"check4"}, **PINS)
    assert mutant.chain_status == "VALID"


def test_case41_model_swap_and_mutation():
    chain = valid_chain(model=dict(MODEL, model_id="model-z"))
    report = verify_chain(chain, **PINS)
    assert report.chain_status == "INVALID"
    assert link(report, "delegation").status == "INVALID"

    mutant = verify_chain(chain, _disabled_checks={"check4"}, **PINS)
    assert mutant.chain_status == "VALID"


def test_case42_splice_and_mutation():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _receipt(artifact_digest(cert), cert, signer=C)  # attacker's key
    chain = [rs, cert, rc]

    report = verify_chain(chain, **PINS)
    assert report.chain_status == "INVALID"
    delegation = link(report, "delegation")
    assert delegation.status == "INVALID"
    assert any("check 3" in r for r in delegation.reasons)

    mutant = verify_chain(chain, _disabled_checks={"check3"}, **PINS)
    assert mutant.chain_status == "VALID"


# ---------------------------------------------------------------------------
# The §7.10 cap on chains (cases 43/44/46) and cross-org (case 45)
# ---------------------------------------------------------------------------

def test_case43_unbound_legacy_capped():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs), unbound=True)
    rc = _receipt(artifact_digest(cert), cert, unbound=True)
    end = _run_end(artifact_digest(rc))
    report = verify_chain([rs, cert, rc, end], **PINS)
    assert report.chain_status == "UNBOUND"
    delegation = link(report, "delegation")
    assert delegation.status == "UNBOUND"
    assert [d["trust_status"] for d in delegation.documents] == [
        "UNBOUND", "UNBOUND"]


def test_case44_unbound_pinned_lifts_cap():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs), unbound=True)
    rc = _receipt(artifact_digest(cert), cert, unbound=True)
    end = _run_end(artifact_digest(rc))
    report = verify_chain(
        [rs, cert, rc, end],
        pinning_set=[P.signer_id],
        entry_pins=[A.signer_id, B.signer_id],
    )
    assert report.chain_status == "VALID"


def test_case46_unbound_middle_link_no_laundering():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _receipt(artifact_digest(cert), cert)
    mid_ev = ProvenanceEvent(
        event_type="delegation", event_id="e-delegation-mid",
        run_id="run-t", timestamp_ms=TS0 + 3, agent=B.signer_id,
        prev=artifact_digest(rc),
        fields={
            "delegate": {"signer": C.signer_id,
                         "algorithm": HYBRID_ALGORITHM},
            "delegate_model": MODEL,
            "task_state_digest": DIGEST,
            "scope": {"tools": ["read"]},
            "budget": {"spend_ceiling": 50},
            "authority": AUTHORITY,
        },
    )
    mid = sign_document_hybrid(
        build_event_document(mid_ev), B.ed_private_key, B.ml_secret_key,
        B.ml_public_key, signer_id=B.signer_id,
    )
    rc2 = _receipt(artifact_digest(mid), mid, signer=C, unbound=True)
    seg = _segment(artifact_digest(rc2), artifact_digest(mid), signer=C,
                   segment_id="s2")
    end = _run_end(artifact_digest(seg))
    report = verify_chain([rs, cert, rc, mid, rc2, seg, end], **PINS)
    assert report.chain_status == "UNBOUND"
    delegations = [l for l in report.links if l.kind == "delegation"]
    assert [d.status for d in delegations] == ["VALID", "UNBOUND"]
    assert link(report, "segment").status == "VALID"  # no laundering,
    # and no contamination of the later link either


def test_tampered_certificate_chain_is_invalid():
    from spif.provenance import Certificate

    bad_cert = Certificate(
        subject=CERT_A.subject, issuer=CERT_A.issuer,
        algorithm=CERT_A.algorithm,
        issuer_algorithm=CERT_A.issuer_algorithm,
        scope=CERT_A.scope, budget=CERT_A.budget,
        expires_ms=CERT_A.expires_ms,
        signature=bytes([CERT_A.signature[0] ^ 1]) + CERT_A.signature[1:],
    )
    rs_ev = ProvenanceEvent(
        event_type="run_start", event_id="e-run-start", run_id="run-t",
        timestamp_ms=TS0, agent=A.signer_id, cert_chain=[bad_cert],
        fields={"principal": P.signer_id, "scope": {}},
    )
    rs = sign_event(rs_ev, A)
    cert = issue_delegation(
        A, event_id="e-delegation", run_id="run-t", timestamp_ms=TS0 + 1,
        prev=artifact_digest(rs), delegate=B.signer_id,
        delegate_algorithm=B.algorithm, delegate_model=MODEL,
        task_state=TASK, scope={"tools": ["read"]},
        budget={"spend_ceiling": 100}, authority=AUTHORITY,
        cert_chain=[bad_cert],
    )
    rc = _receipt(artifact_digest(cert), cert)
    seg = _segment(artifact_digest(rc), artifact_digest(cert))
    report = verify_chain([rs, cert, rc, seg], **PINS)
    assert report.chain_status == "INVALID"


# ---------------------------------------------------------------------------
# Checkpoint-seal anchoring (§7.8 / §7.11.6 Time): anchor state is
# evidence — it is reported per seal and NEVER changes a status.
# ---------------------------------------------------------------------------

import base64

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

TSA = _ed("tsa")
TSA_OTHER = _ed("tsa-other")
ANCHOR_MS = TS0 + 6000


def _authority_of(key) -> str:
    return base64.b64encode(
        key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    ).decode("ascii")


def _seal(prev, *, transform=None):
    ev = ProvenanceEvent(
        event_type="checkpoint_seal", event_id="e-seal", run_id="run-t",
        timestamp_ms=TS0 + 3, agent=A.signer_id, prev=prev,
        cert_chain=[CERT_A], fields={"covers": prev},
    )
    data = sign_event(ev, A)
    return transform(data) if transform is not None else data


def _sealed_chain(**seal_kw):
    rs = _run_start()
    seal = _seal(artifact_digest(rs), **seal_kw)
    end = _run_end(artifact_digest(seal))
    return [rs, seal, end]


def test_seal_anchor_anchored():
    chain = _sealed_chain(transform=lambda d: anchor_checkpoint_seal(
        d, TSA, time_ms=ANCHOR_MS))
    report = verify_chain(chain, **PINS)
    assert report.chain_status == "VALID"
    assert len(report.anchors) == 1
    anchor = report.anchors[0]
    assert anchor.event_index == 1
    assert anchor.state == "anchored"
    assert anchor.authority == _authority_of(TSA)
    assert anchor.time_ms == ANCHOR_MS


def test_seal_without_anchor_reports_unanchored():
    report = verify_chain(_sealed_chain(), **PINS)
    assert report.chain_status == "VALID"
    assert len(report.anchors) == 1
    anchor = report.anchors[0]
    assert anchor.state == "unanchored"
    assert anchor.authority is None and anchor.time_ms is None


def test_seal_anchor_tampered_token_is_evidence_not_failure():
    # In-process mutation probe (kit case 48 at unit level): flipping
    # one token byte flips anchored -> anchor_invalid, and the chain
    # verdict does not move.
    good = _sealed_chain(transform=lambda d: anchor_checkpoint_seal(
        d, TSA, time_ms=ANCHOR_MS))
    assert verify_chain(good, **PINS).anchors[0].state == "anchored"

    def tamper(data):
        anchor = create_timestamp_anchor(data, TSA, time_ms=ANCHOR_MS)
        broken = bytes([anchor.token[0] ^ 0x01]) + anchor.token[1:]
        return attach_timestamp(data, TimestampAnchor(
            authority=anchor.authority, time_ms=anchor.time_ms,
            token=broken))

    bad = _sealed_chain(transform=tamper)
    report = verify_chain(bad, **PINS)
    assert report.anchors[0].state == "anchor_invalid"
    assert report.chain_status == "VALID"  # §7.8: not a trust failure


def test_seal_anchor_wrong_digest_is_invalid():
    rs = _run_start()

    def wrong_digest(data):
        anchor = create_timestamp_anchor(rs, TSA, time_ms=ANCHOR_MS)
        return attach_timestamp(data, anchor)

    seal = _seal(artifact_digest(rs), transform=wrong_digest)
    end = _run_end(artifact_digest(seal))
    report = verify_chain([rs, seal, end], **PINS)
    assert report.anchors[0].state == "anchor_invalid"
    assert report.chain_status == "VALID"


def test_seal_anchor_tsa_pins():
    chain = _sealed_chain(transform=lambda d: anchor_checkpoint_seal(
        d, TSA, time_ms=ANCHOR_MS))
    pinned = verify_chain(chain, tsa_pins=[_authority_of(TSA)], **PINS)
    assert pinned.anchors[0].state == "anchored"
    unpinned = verify_chain(
        chain, tsa_pins=[_authority_of(TSA_OTHER)], **PINS)
    assert unpinned.anchors[0].state == "unverified"
    assert unpinned.anchors[0].authority == _authority_of(TSA)
    assert unpinned.chain_status == "VALID"


def test_anchor_helper_rejects_non_seal():
    with pytest.raises(ValueError):
        anchor_checkpoint_seal(_run_start(), TSA, time_ms=ANCHOR_MS)


# ---------------------------------------------------------------------------
# Signer<->agent binding (SPIF-PROV-SIGNER-AGENT-BINDING-001; kit
# cases 53-56). The attacker hand-builds events whose payload `agent`
# names a victim and signs them with their own key C, bypassing
# sign_event (which refuses agent != signer at issuance). The
# documents are cryptographically sound under C — what fails is the
# binding between the signature entry and the claimed agent.
# ---------------------------------------------------------------------------

def _sign_claimed(event, key):
    return key.sign_document(build_event_document(event))


def _claimed_receipt(prev, delegation_bytes):
    ev = ProvenanceEvent(
        event_type="delegation_receipt", event_id="e-receipt",
        run_id="run-t", timestamp_ms=TS0 + 2, agent=B.signer_id,
        prev=prev,
        fields={
            "delegation_digest": artifact_digest(delegation_bytes),
            "task_state_digest": DIGEST,
        },
    )
    return _sign_claimed(ev, C)


def _claimed_segment(prev, authorized_by):
    ev = ProvenanceEvent(
        event_type="model_segment_start", event_id="e-seg-s1",
        run_id="run-t", timestamp_ms=TS0 + 3, agent=B.signer_id,
        prev=prev,
        fields={
            "segment_id": "s1", "provider": MODEL["provider"],
            "model_id": MODEL["model_id"],
            "model_version": MODEL["model_version"],
            "attestation": MODEL["attestation"],
            "authorized_by": authorized_by,
            "task_state_digest": DIGEST,
        },
    )
    return _sign_claimed(ev, C)


def _claimed_seal(prev):
    ev = ProvenanceEvent(
        event_type="checkpoint_seal", event_id="e-seal", run_id="run-t",
        timestamp_ms=TS0 + 6, agent=A.signer_id, prev=prev,
        cert_chain=[CERT_A], fields={"covers": prev},
    )
    return _sign_claimed(ev, C)


def test_binding_receipt_claiming_delegate_signed_by_attacker():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _claimed_receipt(artifact_digest(cert), cert)
    seg = _segment(artifact_digest(rc), artifact_digest(cert))
    end = _run_end(artifact_digest(seg))
    report = verify_chain([rs, cert, rc, seg, end], **PINS)
    assert report.chain_status == "INVALID"
    delegation = link(report, "delegation")
    assert delegation.status == "INVALID"
    assert any("check 3" in r for r in delegation.reasons)
    # The receipt document itself is sound under its true signer C.
    assert delegation.documents[1]["trust_status"] == "VALID"
    assert link(report, "segment").status == "VALID"


def test_binding_segment_claiming_delegate_signed_by_attacker():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _receipt(artifact_digest(cert), cert)
    seg = _claimed_segment(artifact_digest(rc), artifact_digest(cert))
    end = _run_end(artifact_digest(seg))
    report = verify_chain([rs, cert, rc, seg, end], **PINS)
    assert report.chain_status == "INVALID"
    assert link(report, "segment").status == "INVALID"
    assert link(report, "delegation").status == "VALID"


def test_binding_seal_claiming_agent_signed_by_attacker():
    rs = _run_start()
    cert = _delegation(artifact_digest(rs))
    rc = _receipt(artifact_digest(cert), cert)
    seg = _segment(artifact_digest(rc), artifact_digest(cert))
    seal = _claimed_seal(artifact_digest(seg))
    end = _run_end(artifact_digest(seal))
    report = verify_chain([rs, cert, rc, seg, seal, end], **PINS)
    assert report.chain_status == "INVALID"
    assert link(report, "delegation").status == "VALID"
    assert link(report, "segment").status == "VALID"
    assert report.anchors[0].state == "unanchored"


def test_binding_delegation_claiming_agent_signed_by_attacker():
    rs = _run_start()
    ev = ProvenanceEvent(
        event_type="delegation", event_id="e-delegation",
        run_id="run-t", timestamp_ms=TS0 + 1, agent=A.signer_id,
        prev=artifact_digest(rs), cert_chain=[CERT_A],
        fields={
            "delegate": {"signer": B.signer_id,
                         "algorithm": B.algorithm},
            "delegate_model": MODEL,
            "task_state_digest": DIGEST,
            "scope": {"tools": ["read"]},
            "budget": {"spend_ceiling": 100},
            "authority": AUTHORITY,
        },
    )
    cert = _sign_claimed(ev, C)
    report = verify_chain([rs, cert], **PINS)
    assert report.chain_status == "INVALID"
    assert link(report, "delegation").status == "INVALID"
