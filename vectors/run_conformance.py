#!/usr/bin/env python3
"""
SPIF conformance runner (v1.3 kit, extended by v1.4).

Executes every case in manifest.json against an implementation and prints
per-case PASS / FAIL / BLOCKED against the expected verification outcome.

The default implementation adapter is spif-py
(`spif.trust.verify_artifact`). Case 02 (cross_implementation_rust) is
special: it runs the Rust implementation's `trust_conformance` binary
(spif-rust) in both directions — Rust verifying the Python-produced
artifact, and spif-py verifying a Rust-produced signed artifact. It is
BLOCKED only when no Rust toolchain/binary is available. Additionally,
the cases in RUST_AGREEMENT_IDS — the canonical-CBOR guard set: cases
18/19 (non-canonical SIGNATURE encodings, SPIF-RUST-NONCANONICAL-
ACCEPT-001), the MULTISIG-bearing case 24, and their agreement
controls — must also match the Rust binary's verdict field-for-field;
a case whose Python verdict passes but whose Rust verdict differs
FAILs, and the case is BLOCKED when no Rust binary is available. Cases 12-15
(hybrid PQ, v1.4) carry ``adapter: pq_hybrid`` and run through
`verify_artifact` in the require_pq gate mode (SPEC §7.9.2); they are
BLOCKED when the ML-DSA backend (pqcrypto) is unavailable. Cases
39-46 (SPEC §7.11 agent provenance) carry ``adapter: provenance``
and run through `spif.provenance.verify_chain`, asserting the
profile-level fields (`chain_status`, per-link statuses and the
underlying documents' trust fields). Cases 47-52 extend the same
adapter with §7.11.6 checkpoint-seal anchor reporting (the per-seal
`anchors` list). Their Rust column is a genuine
agreement check against the Rust binary's profile mode
(`trust_conformance verify-chain`, `spif_rust::provenance`): the
binary evaluates the whole chain itself and the runner compares its
`chain_status` + links with the manifest expectation, field for
field — a Python PASS whose Rust verdict differs FAILs, and the
Rust column is BLOCKED only when no Rust binary is available. Cases
57-61 (SPEC §10.5 stream resume, prefix-bytes chaining) carry
``adapter: stream_resume`` and run through
`spif.streaming.SPIFStreamReader` with the case's token (and prefix
bytes where the case supplies them), asserting `resumed` /
`verified` / `payload_value`; their Rust column is likewise a
genuine agreement check, against the binary's stream mode
(`trust_conformance verify-stream`, `spif_rust::streaming`). The
manifest states this itself: these cases carry ``rust_agreement:
"evaluated"``, and the runner evaluates the Rust axis for exactly
the cases so marked (a case marked ``"blocked"`` is surfaced
BLOCKED on the Rust axis without the binary being invoked). The
manifest fragment is hash-pinned by provenance-hashes.json. To run
another implementation for the remaining cases, replace
`verify_with_spif_py` with an equivalent adapter that maps a case's
artifact + inputs to the same report fields — the manifest is
implementation-agnostic.

Usage:  python run_conformance.py [--verbose]
Exit:   0 when no case FAILs (BLOCKED cases do not fail the run), else 1.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "spif-py"))

from spif.trust import verify_artifact  # noqa: E402


def report_fields(report) -> dict:
    """The report fields the manifest asserts on, from a spif-py report."""
    return {
        "trust_status": report.trust_status,
        "signature_status": report.signature_status,
        "timestamp_status": report.timestamp_status,
        "forged_revocations": report.forged_revocations,
        "references": [
            {"kind": r.kind, "status": r.status} for r in report.references
        ],
    }


def verify_with_spif_py(case: dict) -> dict:
    """Adapter: run one manifest case through spif-py and return the
    report fields the manifest asserts on.

    The kit's expected fields are the classical-gate verdicts (the
    require_pq gate has its own adapter, verify_with_pq_hybrid), so
    the classical gate is requested explicitly: since the v1.4
    hardening the verify_artifact DEFAULT is the PQ-required policy,
    under which the kit's classical cases would report UNVERIFIABLE
    instead of their pinned verdicts."""
    data = (HERE / case["artifact"]).read_bytes()
    inputs = case.get("inputs", {})
    kwargs = {}
    if "revocation_file" in inputs:
        kwargs["revocation_file"] = HERE / inputs["revocation_file"]
    if "tsa_keys" in inputs:
        kwargs["tsa_keys"] = json.loads((HERE / inputs["tsa_keys"]).read_text())
    if "bundle" in inputs:
        kwargs["bundle"] = [(HERE / p).read_bytes() for p in inputs["bundle"]]
    return report_fields(verify_artifact(data, require_pq=False, **kwargs))


class CaseBlocked(Exception):
    """Raised by an adapter when a case cannot execute in this
    environment (reported BLOCKED, never FAIL — same contract as the
    manifest's non-executable cases)."""


def verify_with_pq_hybrid(case: dict) -> dict:
    """Adapter for the hybrid PQ cases (12-15, v1.4): run the case
    through spif-py's trust layer in the require_pq gate mode (SPEC
    §7.9.2), which is the strict hybrid assessment the cases pin."""
    from spif.pq_hybrid import pq_available

    if not pq_available():
        raise CaseBlocked(
            "requires the ML-DSA-65 backend (pqcrypto; pip install "
            "'spif[pq]'); not available in this environment"
        )
    data = (HERE / case["artifact"]).read_bytes()
    return report_fields(verify_artifact(data, require_pq=True))


def verify_with_provenance(case: dict) -> dict:
    """Adapter for the §7.11 agent-provenance cases (39-52): run the
    case's event chain through `spif.provenance.verify_chain` and
    return the profile-level fields the manifest asserts on —
    `chain_status` plus the per-link list (kind, status, attestation,
    each underlying document's trust/signature fields, and the
    link's scope_findings). Cases 47-52 additionally assert the
    per-seal `anchors` list (§7.11.6 anchor reporting); the field is
    returned for every profile case and asserted only where the
    manifest's expected carries it.

    Consumer pins come from the case's `profile_pins` aux file
    ({"pinning_set": [...], "entry_pins": [...]}, generated by
    build_provenance_vectors.py — the signer ids are per-build, so
    they cannot live in the manifest itself).

    The Rust column for these cases is evaluated separately by
    run_rust_profile_agreement_check() against the binary's
    `verify-chain` profile mode — see evaluate_cases()."""
    from spif.pq_hybrid import pq_available
    from spif.provenance import verify_chain

    if not pq_available():
        raise CaseBlocked(
            "requires the ML-DSA-65 backend (pqcrypto; pip install "
            "'spif[pq]'); not available in this environment"
        )
    inputs = case.get("inputs", {})
    chain = [(HERE / p).read_bytes() for p in inputs["chain"]]
    kwargs: dict = {}
    if "profile_pins" in inputs:
        pins = json.loads((HERE / inputs["profile_pins"]).read_text())
        kwargs["pinning_set"] = pins.get("pinning_set", [])
        kwargs["entry_pins"] = pins.get("entry_pins", [])
        if "tsa_pins" in pins:
            kwargs["tsa_pins"] = pins["tsa_pins"]
    report = verify_chain(chain, **kwargs)
    return {
        "chain_status": report.chain_status,
        "links": [
            {
                "kind": link.kind,
                "status": link.status,
                "attestation": link.attestation,
                "documents": link.documents,
                "scope_findings": link.scope_findings,
            }
            for link in report.links
        ],
        "anchors": [
            {
                "event_index": anchor.event_index,
                "state": anchor.state,
                "authority": anchor.authority,
                "time_ms": anchor.time_ms,
            }
            for anchor in report.anchors
        ],
    }


def verify_with_stream_resume(case: dict) -> dict:
    """Adapter for the §10.5 stream-resume cases (57-61): run the
    case's artifact through `spif.streaming.SPIFStreamReader` with
    the case's resume token and — where the case supplies one — the
    prefix bytes file, and return the stream-level fields the
    manifest asserts on (`resumed`, `verified`, `payload_value`).
    A reader construction refusal (a token/prefix pair that does not
    bind) is a legitimate outcome, reported as all-false — the cases
    for wrong/truncated prefixes expect exactly that.

    The Rust column for these cases is evaluated separately by
    run_rust_stream_agreement_check() against the binary's
    `verify-stream` mode — see evaluate_cases()."""
    from spif.streaming import SPIFStreamReader

    inputs = case.get("inputs", {})
    data = (HERE / case["artifact"]).read_bytes()
    tokens = json.loads((HERE / inputs["token_file"]).read_text())
    token = tokens[inputs["token"]]
    prefix = None
    if "prefix_file" in inputs:
        prefix = (HERE / inputs["prefix_file"]).read_bytes()
    try:
        reader = SPIFStreamReader(resume_token=token,
                                  resume_prefix_bytes=prefix)
    except ValueError:
        return {"resumed": False, "verified": False, "payload_value": None}
    events = reader.feed(data)
    verified = [e for e in events if e.type == "verified"]
    return {
        "resumed": any(e.type == "resumed" for e in events),
        "verified": bool(verified),
        "payload_value": (
            verified[0].document.payload[0].value if verified else None
        ),
    }


def verify_case(case: dict) -> dict:
    """Dispatch on the case's adapter (default: the trust layer)."""
    if case.get("adapter") == "pq_hybrid":
        return verify_with_pq_hybrid(case)
    if case.get("adapter") == "provenance":
        return verify_with_provenance(case)
    if case.get("adapter") == "stream_resume":
        return verify_with_stream_resume(case)
    return verify_with_spif_py(case)


RUST_BIN = HERE.parent / "spif-rust" / "target" / "release" / "trust_conformance"


def rust_conformance_binary() -> Path | None:
    """Locate the Rust trust_conformance binary, building it with cargo
    when needed. None when Rust is unavailable in this environment."""
    if RUST_BIN.exists():
        return RUST_BIN
    cargo = shutil.which("cargo")
    if cargo is None:
        return None
    env = dict(os.environ, CARGO_HTTP_MULTIPLEXING="false")
    build = subprocess.run(
        [cargo, "build", "--release", "--bin", "trust_conformance"],
        cwd=HERE.parent / "spif-rust",
        capture_output=True, text=True, env=env, timeout=1200,
    )
    if build.returncode != 0 or not RUST_BIN.exists():
        return None
    return RUST_BIN


# Cases that must agree between spif-py and the Rust trust_conformance
# binary, field for field. The kit's expected fields are the
# classical-gate verdicts, so the binary is invoked with --classical
# (the classical gate requested explicitly, exactly as the spif-py
# default adapter does with require_pq=False): since the v1.4
# hardening the binary's flag-free default is the PQ-required policy,
# under which the kit's classical cases would report UNVERIFIABLE.
# 18/19 are the non-canonical SIGNATURE cases of
# SPIF-RUST-NONCANONICAL-ACCEPT-001; 24 carries the kit's MULTISIG
# chunk; 01/06/17/20/21 are the agreement controls (valid, revoked,
# duplicate-key x2, trailing bytes). 26-34 are the wire-0x03
# per-version canonical cases: both implementations must return the
# same verdict on each side of the version line (key order, float
# width, bignum minimality, and the legacy-vs-bytewise integer-key
# order pair). 37/38 are the §7.10 classical-gate cases (bound
# construction VALID; unbound construction capped UNBOUND): both
# implementations must produce the capped taxonomy identically.
RUST_AGREEMENT_IDS = {"01", "06", "17", "18", "19", "20", "21", "24",
                      "26", "27", "28", "29", "30", "31", "32", "33", "34",
                      "37", "38"}


def run_rust_agreement_check(case: dict) -> tuple[str, str | None]:
    """Run one case through the Rust binary and compare its report
    fields with the manifest expectation. Returns (status, reason)
    with status PASS / FAIL / BLOCKED."""
    binary = rust_conformance_binary()
    if binary is None:
        return "BLOCKED", (
            "rust-agreement check requires the Rust toolchain (cargo/"
            "rustc) to build the spif-rust trust_conformance binary; "
            "Rust is not available in this environment"
        )
    try:
        proc = subprocess.run(
            [str(binary), "verify", str(HERE / case["artifact"]),
             "--classical"],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            return "FAIL", (
                f"rust verify exited {proc.returncode}: "
                f"{proc.stderr.strip()}"
            )
        got = json.loads(proc.stdout)
    except Exception as e:
        return "FAIL", f"rust verify raised: {e!r}"
    expected = case["expected"]
    mismatches = [
        f"rust-agreement {k}: expected {expected[k]!r}, got {got.get(k)!r}"
        for k in expected
        if got.get(k) != expected[k]
    ]
    if mismatches:
        return "FAIL", "; ".join(mismatches)
    return "PASS", None


def run_rust_profile_agreement_check(case: dict) -> tuple[str, str | None]:
    """Run one §7.11 profile case through the Rust binary's profile
    mode (`trust_conformance verify-chain`) and compare its report
    fields with the manifest expectation — the profile counterpart
    of run_rust_agreement_check. Returns (status, reason) with
    status PASS / FAIL / BLOCKED (BLOCKED only when no Rust binary
    is available in this environment)."""
    binary = rust_conformance_binary()
    if binary is None:
        return "BLOCKED", (
            "rust-agreement check requires the Rust toolchain (cargo/"
            "rustc) to build the spif-rust trust_conformance binary; "
            "Rust is not available in this environment"
        )
    inputs = case.get("inputs", {})
    cmd = [str(binary), "verify-chain"]
    cmd += [str(HERE / p) for p in inputs["chain"]]
    if "profile_pins" in inputs:
        cmd += ["--profile-pins", str(HERE / inputs["profile_pins"])]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            return "FAIL", (
                f"rust verify-chain exited {proc.returncode}: "
                f"{proc.stderr.strip()}"
            )
        got = json.loads(proc.stdout)
    except Exception as e:
        return "FAIL", f"rust verify-chain raised: {e!r}"
    expected = case["expected"]
    mismatches = [
        f"rust-agreement {k}: expected {expected[k]!r}, got {got.get(k)!r}"
        for k in expected
        if got.get(k) != expected[k]
    ]
    if mismatches:
        return "FAIL", "; ".join(mismatches)
    return "PASS", None


def run_rust_stream_agreement_check(case: dict) -> tuple[str, str | None]:
    """Run one §10.5 stream-resume case through the Rust binary's
    stream mode (`trust_conformance verify-stream`) and compare its
    report fields with the manifest expectation — the stream
    counterpart of run_rust_profile_agreement_check. Returns
    (status, reason) with status PASS / FAIL / BLOCKED (BLOCKED only
    when no Rust binary is available in this environment)."""
    binary = rust_conformance_binary()
    if binary is None:
        return "BLOCKED", (
            "rust-agreement check requires the Rust toolchain (cargo/"
            "rustc) to build the spif-rust trust_conformance binary; "
            "Rust is not available in this environment"
        )
    inputs = case.get("inputs", {})
    tokens = json.loads((HERE / inputs["token_file"]).read_text())
    cmd = [str(binary), "verify-stream", str(HERE / case["artifact"]),
           "--token", tokens[inputs["token"]]]
    if "prefix_file" in inputs:
        cmd += ["--prefix-file", str(HERE / inputs["prefix_file"])]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            return "FAIL", (
                f"rust verify-stream exited {proc.returncode}: "
                f"{proc.stderr.strip()}"
            )
        got = json.loads(proc.stdout)
    except Exception as e:
        return "FAIL", f"rust verify-stream raised: {e!r}"
    expected = case["expected"]
    mismatches = [
        f"rust-agreement {k}: expected {expected[k]!r}, got {got.get(k)!r}"
        for k in expected
        if got.get(k) != expected[k]
    ]
    if mismatches:
        return "FAIL", "; ".join(mismatches)
    return "PASS", None


def run_cross_implementation_case(case: dict) -> tuple[str, str | None]:
    """Case 02: cross-implementation parity, in both directions.

    Part A: the Rust binary verifies case 01's Python-produced artifact.
    Part B: the Rust binary signs an artifact; spif-py verifies it.
    Both must produce exactly the case's expected report fields.
    """
    binary = rust_conformance_binary()
    if binary is None:
        return "BLOCKED", (
            "requires the Rust toolchain (cargo/rustc) to build the "
            "spif-rust trust_conformance binary; Rust is not available "
            "in this environment"
        )
    expected = case["expected"]
    mismatches: list[str] = []

    def compare(tag: str, got: dict) -> None:
        mismatches.extend(
            f"{tag} {k}: expected {expected[k]!r}, got {got.get(k)!r}"
            for k in expected
            if got.get(k) != expected[k]
        )

    # Part A — Rust verifies the Python-produced artifact.
    try:
        proc = subprocess.run(
            [str(binary), "verify", str(HERE / case["artifact"]),
             "--classical"],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            mismatches.append(
                f"rust verify exited {proc.returncode}: {proc.stderr.strip()}"
            )
        else:
            compare("rust-verify", json.loads(proc.stdout))
    except Exception as e:
        mismatches.append(f"rust verify raised: {e!r}")

    # Part B — Python verifies the Rust-produced artifact.
    try:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "rust_signed.spif"
            proc = subprocess.run(
                [str(binary), "sign", str(out)],
                capture_output=True, text=True, timeout=300,
            )
            if proc.returncode != 0:
                mismatches.append(
                    f"rust sign exited {proc.returncode}: {proc.stderr.strip()}"
                )
            else:
                compare("py-verify", report_fields(
                    verify_artifact(out.read_bytes(), require_pq=False)))
    except Exception as e:
        mismatches.append(f"py verify of rust artifact raised: {e!r}")

    if mismatches:
        return "FAIL", "; ".join(mismatches)
    return "PASS", None


def evaluate_cases() -> list[dict]:
    manifest = json.loads((HERE / "manifest.json").read_text())
    results = []
    for case in manifest["cases"]:
        entry = {"id": case["id"], "name": case["name"]}
        if case["name"] == "cross_implementation_rust":
            result, reason = run_cross_implementation_case(case)
            entry["result"] = result
            if reason:
                entry["reason"] = reason
            results.append(entry)
            continue
        if not case.get("executable", True):
            entry["result"] = "BLOCKED"
            entry["reason"] = case.get("blocked_reason", "not executable here")
            results.append(entry)
            continue
        try:
            got = verify_case(case)
        except CaseBlocked as e:
            entry["result"] = "BLOCKED"
            entry["reason"] = str(e)
            results.append(entry)
            continue
        except Exception as e:  # a crash is a FAIL, not a runner abort
            entry["result"] = "FAIL"
            entry["reason"] = f"verifier raised: {e!r}"
            results.append(entry)
            continue
        expected = case["expected"]
        mismatches = [
            f"{k}: expected {expected[k]!r}, got {got.get(k)!r}"
            for k in expected
            if got.get(k) != expected[k]
        ]
        entry["result"] = "PASS" if not mismatches else "FAIL"
        if mismatches:
            entry["reason"] = "; ".join(mismatches)
        if entry["result"] == "PASS" and case["id"] in RUST_AGREEMENT_IDS:
            status, reason = run_rust_agreement_check(case)
            if status != "PASS":
                entry["result"] = status
                entry["reason"] = reason
        if case.get("adapter") == "provenance":
            # The §7.11 profile cases: the manifest's own
            # ``rust_agreement`` field states whether the Rust axis
            # is evaluated for the case. "evaluated" (cases 39-46):
            # the Rust axis is a genuine agreement check — the
            # binary's verify-chain profile mode evaluates the whole
            # chain and its verdict is compared with the manifest
            # expectation, exactly like the RUST_AGREEMENT_IDS
            # document cases (a Python PASS whose Rust verdict
            # differs FAILs the case); the Rust column is BLOCKED
            # only when no Rust binary is available. "blocked": the
            # Rust axis is not evaluated and is surfaced BLOCKED
            # with the case's reason.
            if case.get("rust_agreement") != "evaluated":
                entry["rust_agreement"] = "BLOCKED"
                entry["rust_reason"] = case.get(
                    "rust_blocked_reason",
                    "manifest does not mark this case for Rust "
                    "evaluation",
                )
            elif entry["result"] == "PASS":
                status, reason = run_rust_profile_agreement_check(case)
                if status == "PASS":
                    entry["rust_agreement"] = "PASS"
                elif status == "FAIL":
                    entry["result"] = "FAIL"
                    entry["reason"] = reason
                else:
                    entry["rust_agreement"] = "BLOCKED"
                    entry["rust_reason"] = reason
            else:
                entry["rust_agreement"] = "BLOCKED"
                entry["rust_reason"] = case.get(
                    "rust_blocked_reason", "no Rust implementation"
                )
        if case.get("adapter") == "stream_resume":
            # The §10.5 stream-resume cases (57-61): same contract as
            # the profile cases — the manifest's ``rust_agreement``
            # field states whether the Rust axis is evaluated; the
            # binary's verify-stream mode evaluates the stream itself
            # and its verdict is compared with the manifest
            # expectation, field for field.
            if case.get("rust_agreement") != "evaluated":
                entry["rust_agreement"] = "BLOCKED"
                entry["rust_reason"] = case.get(
                    "rust_blocked_reason",
                    "manifest does not mark this case for Rust "
                    "evaluation",
                )
            elif entry["result"] == "PASS":
                status, reason = run_rust_stream_agreement_check(case)
                if status == "PASS":
                    entry["rust_agreement"] = "PASS"
                elif status == "FAIL":
                    entry["result"] = "FAIL"
                    entry["reason"] = reason
                else:
                    entry["rust_agreement"] = "BLOCKED"
                    entry["rust_reason"] = reason
            else:
                entry["rust_agreement"] = "BLOCKED"
                entry["rust_reason"] = case.get(
                    "rust_blocked_reason", "no Rust implementation"
                )
        results.append(entry)
    return results


def main() -> int:
    verbose = "--verbose" in sys.argv
    results = evaluate_cases()
    for r in results:
        line = f"CASE {r['id']} {r['name']:<32} {r['result']}"
        if r["result"] != "PASS" and "reason" in r:
            line += f"  ({r['reason']})"
        if r.get("rust_agreement") == "PASS":
            line += "  [rust-agreement: PASS]"
        if r.get("rust_agreement") == "BLOCKED":
            line += f"  [rust-agreement: BLOCKED — {r['rust_reason']}]"
        print(line)
    passed = sum(1 for r in results if r["result"] == "PASS")
    failed = sum(1 for r in results if r["result"] == "FAIL")
    blocked = sum(1 for r in results if r["result"] == "BLOCKED")
    print(f"\n{passed} passed, {failed} failed, {blocked} blocked "
          f"of {len(results)} cases")
    if verbose:
        print(json.dumps(results, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
