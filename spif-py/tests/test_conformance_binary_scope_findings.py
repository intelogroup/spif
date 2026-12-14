"""Binary-level §7.11 scope_findings: the Rust `trust_conformance`
binary's `verify-chain` JSON carries each link's scope_findings with
the same field names and values as the spif-py report (and the Rust
library report).

Builds the over-budget chain of
test_provenance_profile.py::test_budget_and_scope_exceedance_are_evidence_not_failure
(segment cost 150 against a spend ceiling of 100, plus the
out-of-scope `exec` tool), executes the built binary on the written
artifacts, and asserts the findings ride the delegation link while
the chain verdict stays VALID (Q3: attested-only in v1 — findings
are evidence, never failures). Skips — never fails — when no Rust
binary/toolchain is available, the kit's BLOCKED philosophy.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from spif.pq_hybrid import generate_hybrid_keypair, pq_available
from spif.provenance import (
    AgentKey,
    ProvenanceEvent,
    issue_certificate,
    issue_delegation,
    sign_event,
    sign_receipt,
    task_state_digest,
    verify_chain,
)
from spif.trust import artifact_digest

pytestmark = pytest.mark.skipif(
    not pq_available(), reason="requires the ML-DSA-65 backend (pqcrypto)"
)

REPO_ROOT = Path(__file__).resolve().parents[2]
RUST_BIN = REPO_ROOT / "spif-rust" / "target" / "release" / "trust_conformance"

TS0 = 1_700_000_000_000
MODEL = {
    "provider": "prov-y",
    "model_id": "model-y",
    "model_version": "2",
    "attestation": "orchestrator",
}
TASK = {"task": "summarize", "document": "d1"}
DIGEST = task_state_digest(TASK)


def _ed(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(f"spif-test-binary-findings:{label}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


P = AgentKey.hybrid(generate_hybrid_keypair(_ed("principal")))
A = AgentKey.hybrid(generate_hybrid_keypair(_ed("agent-a")))
B = AgentKey.hybrid(generate_hybrid_keypair(_ed("agent-b")))
CERT_A = issue_certificate(
    P, A.signer_id, A.algorithm,
    scope={"tools": ["read", "write"]}, budget={"spend_ceiling": 1000},
    expires_ms=TS0 + 86_400_000,
)
AUTHORITY = {"org": P.signer_id, "delegate_org": P.signer_id}


def _rust_binary() -> Path:
    """The release trust_conformance binary, building it with cargo
    when needed (the kit runner's approach); skip when Rust is
    unavailable in this environment."""
    if RUST_BIN.exists():
        return RUST_BIN
    cargo = shutil.which("cargo")
    if cargo is None:
        pytest.skip("no Rust toolchain to build trust_conformance")
    build = subprocess.run(
        [cargo, "build", "--release", "--bin", "trust_conformance"],
        cwd=REPO_ROOT / "spif-rust", capture_output=True, text=True,
        timeout=1200,
    )
    if build.returncode != 0 or not RUST_BIN.exists():
        pytest.skip("trust_conformance binary could not be built")
    return RUST_BIN


def _over_budget_chain() -> list[bytes]:
    rs = sign_event(ProvenanceEvent(
        event_type="run_start", event_id="e-run-start", run_id="run-t",
        timestamp_ms=TS0, agent=A.signer_id, cert_chain=[CERT_A],
        fields={"principal": P.signer_id, "scope": {"tools": ["read"]}},
    ), A)
    cert = issue_delegation(
        A, event_id="e-delegation", run_id="run-t", timestamp_ms=TS0 + 1,
        prev=artifact_digest(rs), delegate=B.signer_id,
        delegate_algorithm=B.algorithm, delegate_model=MODEL,
        task_state=TASK, scope={"tools": ["read"]},
        budget={"spend_ceiling": 100}, authority=AUTHORITY,
        cert_chain=[CERT_A],
    )
    rc = sign_receipt(
        B, event_id="e-receipt", run_id="run-t", timestamp_ms=TS0 + 2,
        prev=artifact_digest(cert), delegation_artifact=cert,
        received_task_state_digest=DIGEST,
    )
    seg = sign_event(ProvenanceEvent(
        event_type="model_segment_start", event_id="e-seg-s1",
        run_id="run-t", timestamp_ms=TS0 + 3, agent=B.signer_id,
        prev=artifact_digest(rc),
        fields={
            "segment_id": "s1",
            "provider": MODEL["provider"],
            "model_id": MODEL["model_id"],
            "model_version": MODEL["model_version"],
            "attestation": MODEL["attestation"],
            "authorized_by": artifact_digest(cert),
            "task_state_digest": DIGEST,
        },
    ), B)
    seg_end = sign_event(ProvenanceEvent(
        event_type="model_segment_end", event_id="e-segend-s1",
        run_id="run-t", timestamp_ms=TS0 + 4, agent=B.signer_id,
        prev=artifact_digest(seg),
        fields={"segment_id": "s1", "cost": 150,
                "tools_used": ["read", "exec"]},
    ), B)
    end = sign_event(ProvenanceEvent(
        event_type="run_end", event_id="e-run-end", run_id="run-t",
        timestamp_ms=TS0 + 9, agent=A.signer_id,
        prev=artifact_digest(seg_end), cert_chain=[CERT_A],
        fields={"status": "ok"},
    ), A)
    return [rs, cert, rc, seg, seg_end, end]


def test_binary_verify_chain_json_carries_scope_findings(tmp_path):
    binary = _rust_binary()
    chain = _over_budget_chain()

    # The Python report on the same chain, for parity of the values.
    report = verify_chain(chain, pinning_set=[P.signer_id])
    assert report.chain_status == "VALID"
    py_delegation = next(l for l in report.links if l.kind == "delegation")
    assert {f["kind"] for f in py_delegation.scope_findings} == {
        "budget_exceeded", "scope_exceeded"}

    paths = []
    for i, doc in enumerate(chain):
        p = tmp_path / f"event{i}.spif"
        p.write_bytes(doc)
        paths.append(str(p))
    pins = tmp_path / "pins.json"
    pins.write_text(json.dumps(
        {"pinning_set": [P.signer_id], "entry_pins": []}))

    proc = subprocess.run(
        [str(binary), "verify-chain", *paths,
         "--profile-pins", str(pins)],
        capture_output=True, text=True, timeout=300,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)

    # Findings are evidence only: the verdict is unchanged.
    assert out["chain_status"] == "VALID"
    delegation = next(l for l in out["links"] if l["kind"] == "delegation")
    assert delegation["status"] == "VALID"
    by_kind = {f["kind"]: f for f in delegation["scope_findings"]}
    assert by_kind["budget_exceeded"] == {
        "kind": "budget_exceeded", "segment_id": "s1",
        "cost": 150, "spend_ceiling": 100,
    }
    assert by_kind["scope_exceeded"] == {
        "kind": "scope_exceeded", "segment_id": "s1",
        "tools_used": ["exec"],
    }
    # The binary's values equal the Python report's, field for field.
    assert delegation["scope_findings"] == py_delegation.scope_findings
    segment = next(l for l in out["links"] if l["kind"] == "segment")
    assert segment["scope_findings"] == []
