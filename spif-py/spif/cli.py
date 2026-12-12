"""SPIF command-line interface."""

from __future__ import annotations
import base64
import struct
from pathlib import Path

import typer

from .reader import SPIFReader, SPIFError
from .renderer import SPIFRenderer
from .format import CHUNK_NAMES

app = typer.Typer(name="spif", help="Semantic Provenance Inference Format tools — v0.2", add_completion=False)


@app.command()
def render(path: Path = typer.Argument(..., help="Path to a .spif file")):
    """Render a SPIF file as human-readable text."""
    typer.echo(
        "WARNING: spif render is for human debugging only. "
        "Confidence bars are visual — do not parse them programmatically. "
        "For model consumption use: spif export --lossless-json",
        err=True,
    )
    try:
        doc = SPIFReader().read(path)
    except SPIFError as e:
        typer.echo(f"ERROR: {e}", err=True)
        raise typer.Exit(1)
    typer.echo(SPIFRenderer().render(doc))


@app.command()
def export(
    path: Path = typer.Argument(..., help="Path to a .spif file"),
    lossless_json: bool = typer.Option(False, "--lossless-json", help="Export as lossless JSON for model consumption (~440 tokens vs ~1350 for base64)"),
    msgpack_export: bool = typer.Option(False, "--msgpack", help="Export as lossless MsgPack bytes"),
    output: Path = typer.Option(None, "--output", "-o", help="Write to file instead of stdout"),
    indent: int = typer.Option(None, "--indent", help="Pretty-print indent level"),
):
    """Export a SPIF file as lossless JSON or MsgPack."""
    selected = int(lossless_json) + int(msgpack_export)
    if selected != 1:
        typer.echo("Specify exactly one export format. Available: --lossless-json, --msgpack", err=True)
        raise typer.Exit(1)

    try:
        doc = SPIFReader().read(path)
    except SPIFError as e:
        typer.echo(f"ERROR: {e}", err=True)
        raise typer.Exit(1)

    if lossless_json:
        from .exporters.lossless_json import to_lossless_json
        result = to_lossless_json(doc, indent=indent)

        if output:
            try:
                output.write_text(result, encoding="utf-8")
            except OSError as e:
                typer.echo(f"ERROR: cannot write {output}: {e}", err=True)
                raise typer.Exit(1)
            typer.echo(f"Exported {path} -> {output}")
        else:
            typer.echo(result)
    else:
        from .exporters.msgpack import to_msgpack
        result = to_msgpack(doc)

        if output:
            try:
                output.write_bytes(result)
            except OSError as e:
                typer.echo(f"ERROR: cannot write {output}: {e}", err=True)
                raise typer.Exit(1)
            typer.echo(f"Exported {path} -> {output}")
        else:
            import sys
            sys.stdout.buffer.write(result)


@app.command()
def validate(
    path: Path = typer.Argument(..., help="Path to a .spif file"),
    strict: bool = typer.Option(False, "--strict", help="Reject unsigned documents"),
):
    """Validate a SPIF file (magic, version, checksum, DAG, schema)."""
    try:
        reader = SPIFReader.strict() if strict else SPIFReader()
        reader.read(path)
        typer.echo(f"OK  {path}")
    except SPIFError as e:
        typer.echo(f"FAIL  {path}: {e}", err=True)
        raise typer.Exit(1)


@app.command()
def inspect(
    path: Path = typer.Argument(..., help="Path to a .spif file"),
    layer: str = typer.Option("all", help="Layer: all | payload | trace | provenance | semantic | alts | signature"),
    json_output: bool = typer.Option(False, "--json", help="Emit machine-readable JSON (EU AI Act Art. 50 fields)"),
):
    """Show a specific layer of a SPIF file."""
    try:
        doc = SPIFReader().read(path)
    except SPIFError as e:
        typer.echo(f"ERROR: {e}", err=True)
        raise typer.Exit(1)

    if json_output:
        import json as _json
        p = doc.provenance
        # Signed means ANY attestation: single SIGNATURE or MULTISIG
        # entries (SPIF-CLI-MULTISIG-DIVERGENCE-001).
        all_sigs = ([doc.signature] if doc.signature else []) + list(doc.signatures)
        typer.echo(_json.dumps({
            "producer": p.source_model if p else None,
            "model_version": p.model_version if p else None,
            "timestamp_ms": p.timestamp_ms if p else None,
            "human_oversight": p.human_oversight if p else None,
            "risk_tier": p.risk_tier if p else None,
            "model_card": p.model_card if p else None,
            "training_data_hash": p.training_data_hash if p else None,
            "energy_wh": p.energy_wh if p else None,
            "signed": bool(all_sigs),
            "signer": all_sigs[0].signer if all_sigs else None,
            "signers": [s.signer for s in all_sigs],
        }, indent=2))
        return

    if layer == "all":
        size = path.stat().st_size
        typer.echo(f"Content-Type: application/x-spif")
        typer.echo(f"File: {path}  ({size} bytes)")

    if layer in ("all", "payload"):
        typer.echo(f"PAYLOAD ({len(doc.payload)} nodes)")
        from .renderer import _render_node
        for n in doc.payload:
            typer.echo(_render_node(n))
    if layer in ("all", "trace") and doc.trace:
        typer.echo(f"\nTRACE ({len(doc.trace)} steps, method={doc.trace_method})")
        depth: dict[str, int] = {}
        for st in doc.trace:
            depth[st.id] = 0 if not st.deps else max(depth.get(d, 0) for d in st.deps) + 1
        from .renderer import _render_step
        for st in doc.trace:
            typer.echo(_render_step(st, indent=depth.get(st.id, 0)))
    if layer in ("all", "provenance") and doc.provenance:
        p = doc.provenance
        typer.echo(
            f"\nPROVENANCE\n"
            f"  model={p.source_model}  temp={p.temperature}  "
            f"hash={p.input_hash[:16] if p.input_hash else 'n/a'}"
        )
    if layer in ("all", "semantic") and doc.semantic:
        typer.echo(f"\nSEMANTIC  model={doc.semantic.embedding_model or 'unspecified'}  dim={doc.semantic.dim}")
    if layer in ("all", "alts") and doc.alternatives:
        typer.echo(f"\nALTERNATIVES  count={len(doc.alternatives)}")
    if layer in ("all", "signature"):
        all_sigs = ([doc.signature] if doc.signature else []) + list(doc.signatures)
        if all_sigs:
            typer.echo("\nSIGNATURE")
            for sig in all_sigs:
                typer.echo(
                    f"  algorithm: {sig.algorithm}\n"
                    f"  signer:    {sig.signer}\n"
                    f"  bytes:     {sig.signature.hex()[:32]}..."
                )
        else:
            typer.echo("\nSIGNATURE  none")


@app.command()
def hexdump(path: Path = typer.Argument(..., help="Path to a .spif file")):
    """Show the raw chunk structure of a SPIF file."""
    try:
        data = path.read_bytes()
    except OSError as e:
        typer.echo(f"ERROR: cannot read {path}: {e}", err=True)
        raise typer.Exit(1)
    if len(data) < 11:
        typer.echo(
            f"ERROR: {path}: too short to be a SPIF file ({len(data)} bytes)",
            err=True)
        raise typer.Exit(1)
    typer.echo(f"magic:   {data[:9].hex()}")
    typer.echo(f"version: {data[9]:02x}")
    typer.echo(f"flags:   {data[10]:08b}")
    offset = 11
    while offset < len(data):
        if offset + 5 > len(data):
            break
        chunk_type, length = struct.unpack_from(">BI", data, offset)
        name = CHUNK_NAMES.get(chunk_type, f"0x{chunk_type:02x}")
        typer.echo(f"chunk:   {name:<12} offset={offset:6d}  length={length}")
        offset += 5 + length


@app.command()
def sign(
    path: Path = typer.Argument(..., help="Path to a .spif file to sign"),
    key: Path = typer.Option(..., help="Path to ed25519 private key file (PEM or raw 32-byte seed)"),
    output: Path = typer.Option(None, help="Output path (default: overwrite input)"),
    signer_id: str = typer.Option("local", help="Signer identifier (URL or name)"),
):
    """Sign a SPIF file with an ed25519 private key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from .crypto import sign_document
    from .writer import SPIFWriter

    # Load private key
    try:
        key_bytes = key.read_bytes()
    except OSError as e:
        typer.echo(f"ERROR loading key: cannot read {key}: {e}", err=True)
        raise typer.Exit(1)
    try:
        if key_bytes.startswith(b"-----"):
            private_key = load_pem_private_key(key_bytes, password=None)
        else:
            # Raw 32-byte seed
            private_key = Ed25519PrivateKey.from_private_bytes(key_bytes[:32])
    except Exception as e:
        typer.echo(f"ERROR loading key: {e}", err=True)
        raise typer.Exit(1)

    # Read existing document
    try:
        doc = SPIFReader().read(path)
    except SPIFError as e:
        typer.echo(f"ERROR reading file: {e}", err=True)
        raise typer.Exit(1)

    final_signer = None if signer_id == "local" else signer_id
    signed_bytes = sign_document(doc, private_key, signer_id=final_signer)

    out_path = output or path
    try:
        out_path.write_bytes(signed_bytes)
    except OSError as e:
        typer.echo(f"ERROR: cannot write {out_path}: {e}", err=True)
        raise typer.Exit(1)
    typer.echo(f"Signed  {out_path}  (signer: {doc.signature.signer[:32]}{'...' if len(doc.signature.signer) > 32 else ''})")


import re as _re

# A base64 raw ed25519 public key: 43 base64 chars + optional padding.
# Names (authority / signer id) may themselves be base64 ending in "="
# or URLs containing "=", so NAME=VALUE cannot be split on the first
# "=" — anchor on the trailing key token instead ("=" is not a base64
# char, so the match can never span the separator).
_KV_VALUE_RE = _re.compile(r"[A-Za-z0-9+/]{40,}={0,2}$")


def _parse_kv_options(items, flag: str) -> dict[str, str]:
    """Parse repeatable NAME=BASE64KEY options; clean error on bad shape."""
    out: dict[str, str] = {}
    for item in items or []:
        m = _KV_VALUE_RE.search(item)
        if not m or m.start() < 2 or item[m.start() - 1] != "=":
            typer.echo(
                f"ERROR: {flag} expects NAME=BASE64KEY, got {item!r}", err=True)
            raise typer.Exit(1)
        out[item[: m.start() - 1]] = m.group(0)
    return out


def _load_revocation_statements_strict(rfile: Path):
    """Strict per-file loader for CLI ``--revocations``.

    The library loader (``trust.load_revocation_statements``) is lenient
    by design — an absent file loads as zero statements — but on the CLI
    trust path an explicitly supplied file must fail closed instead
    (SPIF-CLI-REVOCATION-MISSING-001 / SPIF-CLI-REVOCATION-WRONGSHAPE-001):
    the path must be an existing regular file, parse as a JSON object,
    and carry a ``revocations`` list. Any violation raises ValueError;
    the caller turns it into ERROR + exit 1. Strictness is per file, so
    in a multi-file invocation one bad file fails the whole verification
    even when a sibling loads fine.
    """
    import json as _json

    from .trust import load_revocation_statements

    p = Path(rfile)
    if not p.is_file():
        raise ValueError("file does not exist or is not a regular file")
    try:
        data = _json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise ValueError(f"cannot parse file as JSON: {e}") from e
    if not isinstance(data, dict):
        raise ValueError("file must contain a JSON object")
    if not isinstance(data.get("revocations"), list):
        raise ValueError('file must contain a "revocations" list')
    return load_revocation_statements(p)


def _run_trust_verify(
    path: Path,
    data: bytes,
    *,
    pubkey: str | None,
    revocation_files,
    tsa_key_items,
    bundle_paths,
    known_key_items,
    require_pq: bool | None = None,
    expect_signer_items=None,
) -> None:
    """v1.3 trust-report verification (spif.trust.verify_artifact).

    ``require_pq`` is tri-state: None (the default) applies the
    PQ-required policy, True the §7.9.2 require_pq gate, False the
    classical gate — see spif.trust.verify_artifact."""
    from .trust import verify_artifact

    tsa_keys = _parse_kv_options(tsa_key_items, "--tsa-key")
    known_keys = _parse_kv_options(known_key_items, "--known-key")

    if pubkey:
        # Map the explicit key onto the artifact's signer ids (the trust
        # layer's equivalent of the legacy --pubkey override).
        try:
            doc0 = SPIFReader().decode(data)
            ids = ([doc0.signature.signer] if doc0.signature else []) + [
                s.signer for s in doc0.signatures]
            for sid in ids:
                known_keys.setdefault(sid, pubkey)
        except SPIFError:
            pass  # verify_artifact will surface the parse failure

    statements = []
    for rfile in revocation_files or []:
        try:
            statements.extend(_load_revocation_statements_strict(rfile))
        except Exception as e:
            typer.echo(f"ERROR: cannot load revocation file {rfile}: {e}", err=True)
            raise typer.Exit(1)

    bundle: list[bytes] = []
    for bpath in bundle_paths or []:
        try:
            if bpath.is_dir():
                bundle.extend(
                    f.read_bytes() for f in sorted(bpath.iterdir()) if f.is_file())
            else:
                bundle.append(bpath.read_bytes())
        except OSError as e:
            typer.echo(f"ERROR: cannot read bundle {bpath}: {e}", err=True)
            raise typer.Exit(1)

    report = verify_artifact(
        data,
        revocations=statements,
        tsa_keys=tsa_keys or None,
        bundle=bundle or None,
        known_keys=known_keys or None,
        require_pq=require_pq,
        expected_signers=set(expect_signer_items) if expect_signer_items else None,
    )

    typer.echo(f"{report.trust_status}  {path}  (trust report)")
    typer.echo(f"  signature: {report.signature_status}")
    typer.echo(f"  digest:    {report.artifact_digest}")
    typer.echo(f"  signers:   {', '.join(report.signers) or 'none'}")
    if report.revocations_applied:
        typer.echo(f"  revocations applied: {len(report.revocations_applied)}")
    if report.forged_revocations:
        typer.echo(f"  forged revocations: {report.forged_revocations}")
    typer.echo(f"  timestamp: {report.timestamp_status}")
    cross = [r for r in report.references if r.kind == "cross-document"]
    if cross:
        resolved = sum(1 for r in cross if r.status == "resolved")
        typer.echo(
            f"  references: {len(cross)} cross-document "
            f"({resolved} resolved, {len(cross) - resolved} unresolved)")
    for err in report.errors:
        typer.echo(f"  error: {err}")

    if report.trust_status == "VALID":
        raise typer.Exit(0)
    if report.trust_status == "UNSIGNED":
        raise typer.Exit(2)
    raise typer.Exit(1)


@app.command()
def verify(
    path: Path = typer.Argument(..., help="Path to a signed .spif file"),
    pubkey: str = typer.Option(None, help="Base64 ed25519 public key (overrides signer field)"),
    trust: bool = typer.Option(False, "--trust", help="Print the v1.3 trust report (revocation, timestamp, cross-document status)"),
    revocation_files: list[Path] = typer.Option(None, "--revocations", help="Revocation-list file (v1.3; repeatable)"),
    tsa_key_items: list[str] = typer.Option(None, "--tsa-key", help="Pinned TSA key as AUTHORITY=BASE64 (repeatable)"),
    bundle_paths: list[Path] = typer.Option(None, "--bundle", help="Local bundle .spif file or directory for cross-document resolution (repeatable)"),
    known_key_items: list[str] = typer.Option(None, "--known-key", help="Signer key as SIGNER_ID=BASE64 for non-self-describing signers (repeatable)"),
    require_pq: bool = typer.Option(False, "--require-pq", help="Require post-quantum verification of hybrid/PQ-only entries (SPEC §7.9.2 gate mode; implies --trust)"),
    classical: bool = typer.Option(False, "--classical", help="Opt out of the PQ-required default: verify with the classical gate (hybrid entries by their ed25519 component; classical-only entries VALID)"),
    expect_signer_items: list[str] = typer.Option(None, "--expect-signer", help="Pin the expected signer id (the full §7.9.1 signer id for a hybrid signer; repeatable — the artifact's attested signer set must equal the given set exactly; implies --trust)"),
):
    """Verify the signature in a SPIF file.

    With --trust or any v1.3 trust input (--revocations, --tsa-key,
    --bundle, --known-key), prints the full trust report instead:
    status VALID/REVOKED/INVALID/UNSIGNED/UNVERIFIABLE/UNBOUND, forged
    revocations, timestamp state, and cross-document resolution.
    UNBOUND (v1.5, SPEC §7.10): the signature verifies, but the entry
    uses the unbound hybrid construction and no --expect-signer pin
    vouches for its key pairing.
    --require-pq (v1.4) selects the require_pq gate mode for hybrid
    (ed25519+ml-dsa-65) and PQ-only entries and implies --trust.
    --expect-signer pins the expected signer set (repeatable; the
    artifact's attested signer set must equal it exactly) and also
    implies --trust.

    DEFAULT POLICY: post-quantum verification is required by default
    — hybrid entries must verify BOTH components, PQ-only entries are
    ML-DSA-verified, and a classical-only (ed25519) artifact is
    UNVERIFIABLE under the default (its signature is still checked; a
    bad one is INVALID). Pass --classical to verify with the
    pre-v1.4-hardening classical gate instead.
    Exit codes: 0 = VALID, 1 = INVALID/REVOKED/UNVERIFIABLE or error,
    2 = UNSIGNED.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature

    try:
        data = path.read_bytes()
    except OSError as e:
        typer.echo(f"ERROR: cannot read {path}: {e}", err=True)
        raise typer.Exit(1)

    if require_pq and classical:
        typer.echo(
            "ERROR: --require-pq and --classical are mutually exclusive",
            err=True)
        raise typer.Exit(2)

    # Tri-state gate: True = explicit --require-pq, False = explicit
    # --classical opt-out, None = the PQ-required default policy.
    gate: bool | None = True if require_pq else (False if classical else None)

    if trust or revocation_files or tsa_key_items or bundle_paths or known_key_items or require_pq or expect_signer_items:
        _run_trust_verify(
            path, data, pubkey=pubkey,
            revocation_files=revocation_files, tsa_key_items=tsa_key_items,
            bundle_paths=bundle_paths, known_key_items=known_key_items,
            require_pq=gate,
            expect_signer_items=expect_signer_items,
        )
        return
    try:
        doc = SPIFReader().decode(data)
    except SPIFError as e:
        typer.echo(f"ERROR: {e}", err=True)
        raise typer.Exit(1)

    sigs = ([doc.signature] if doc.signature is not None else []) + list(doc.signatures)
    if not sigs:
        typer.echo("UNSIGNED  no signature chunk present")
        raise typer.Exit(2)

    if doc.signatures:
        # MULTISIG attestation (with or without a co-present single
        # entry — decode() rejects that combination, so in practice
        # this is the multisig-only form). The verdict comes from the
        # reader's shared verification path wherever possible, so the
        # CLI can never disagree with the library on the same bytes: a
        # genuine multisig envelope is VALID, a forged entry INVALID —
        # never UNSIGNED (SPIF-CLI-MULTISIG-DIVERGENCE-001).
        pq_present = any(
            s.algorithm in ("ed25519+ml-dsa-65", "ml-dsa-65",
                            "ed25519+ml-dsa-65-bound") for s in sigs)
        if pubkey is None and not pq_present:
            try:
                SPIFReader().verify_signature(data)
            except SPIFError as e:
                typer.echo(
                    f"INVALID  signature verification failed for {path}: {e}",
                    err=True)
                raise typer.Exit(1)
            if gate is None:
                # PQ-required default policy: a classical-only
                # attestation is genuine but does not satisfy the
                # policy (use --classical for the classical gate).
                typer.echo(
                    f"UNVERIFIABLE  classical-only signature does not "
                    f"satisfy the default PQ-required policy for {path}",
                    err=True)
                raise typer.Exit(1)
            typer.echo(f"VALID  {path}  (signer: {sigs[0].signer[:40]})")
            return
        # --pubkey override and/or PQ-bearing entries: assess per entry
        # over the shared signing body.
        from .pq_hybrid import assess_pq_entry
        from .trust import signing_body_of

        body = signing_body_of(data)
        outcomes: list[str] = []
        for sig in sigs:
            if sig.algorithm in ("ed25519+ml-dsa-65", "ml-dsa-65",
                                 "ed25519+ml-dsa-65-bound"):
                assessment = assess_pq_entry(
                    sig.algorithm, sig.signer, sig.signature, body,
                    require_pq=gate is not False,
                    known_keys={sig.signer: pubkey} if pubkey else None)
                outcomes.append(assessment.status)
                continue
            if sig.algorithm != "ed25519":
                outcomes.append("unverifiable")
                continue
            try:
                pub_bytes = base64.b64decode(pubkey or sig.signer)
                Ed25519PublicKey.from_public_bytes(pub_bytes).verify(
                    sig.signature, body)
                # Under the PQ-required default a classical entry is
                # genuine but does not satisfy the policy.
                outcomes.append("valid" if gate is not None else "unverifiable")
            except InvalidSignature:
                outcomes.append("invalid")
            except Exception:
                outcomes.append("unverifiable")
        if all(o == "valid" for o in outcomes):
            typer.echo(f"VALID  {path}  (signer: {sigs[0].signer[:40]})")
            return
        if any(o == "invalid" for o in outcomes):
            typer.echo(f"INVALID  signature verification failed for {path}", err=True)
            raise typer.Exit(1)
        if any(o == "unverifiable" for o in outcomes):
            typer.echo(f"UNVERIFIABLE  signature cannot be verified for {path}", err=True)
            raise typer.Exit(1)
        # §7.10: every entry verified cryptographically, but at least
        # one is an unpinned unbound-construction entry.
        typer.echo(
            f"UNBOUND  signature verifies but uses the unbound hybrid "
            f"construction with no signer pin for {path}", err=True)
        raise typer.Exit(1)

    if doc.signature.algorithm in (
        "ed25519+ml-dsa-65", "ml-dsa-65", "ed25519+ml-dsa-65-bound"
    ):
        # v1.4 (SPEC §7.9.2): PQ-bearing entries are assessed through
        # the gate machinery — under the PQ-required default (or
        # --require-pq); --classical selects the classical gate. The
        # legacy path below only understands a bare ed25519
        # signer/signature pair and would misreport these.
        from .pq_hybrid import assess_pq_entry
        from .trust import signing_body_of

        assessment = assess_pq_entry(
            doc.signature.algorithm,
            doc.signature.signer,
            doc.signature.signature,
            signing_body_of(data),
            require_pq=gate is not False,
        )
        if assessment.status == "valid":
            typer.echo(f"VALID  {path}  (signer: {doc.signature.signer[:40]})")
            return
        if assessment.status == "invalid":
            typer.echo(f"INVALID  signature verification failed for {path}", err=True)
            raise typer.Exit(1)
        if assessment.status == "unbound":
            typer.echo(
                f"UNBOUND  {assessment.detail} for {path}", err=True)
            raise typer.Exit(1)
        typer.echo(f"UNVERIFIABLE  {assessment.detail} for {path}", err=True)
        raise typer.Exit(1)

    # Find body_to_sign
    from .format import MAGIC as _MAGIC
    offset = len(_MAGIC) + 2
    sig_chunk_offset = None
    while offset < len(data):
        if offset + 5 > len(data):
            break
        chunk_type, length = struct.unpack_from(">BI", data, offset)
        if chunk_type == 0x07:  # CHUNK_SIGNATURE
            sig_chunk_offset = offset
            break
        if chunk_type == 0xFF:  # CHUNK_CHECKSUM
            break
        offset += 5 + length

    if sig_chunk_offset is None:
        typer.echo("UNSIGNED  signature chunk not found in body")
        raise typer.Exit(2)

    body_to_sign = data[:sig_chunk_offset]
    key_b64 = pubkey or doc.signature.signer

    try:
        pub_bytes = base64.b64decode(key_b64)
        from .crypto import is_weak_ed25519_public_key
        if is_weak_ed25519_public_key(pub_bytes):
            raise InvalidSignature("weak (small-order) public key")
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(doc.signature.signature, body_to_sign)
        if gate is None:
            # PQ-required default policy: a classical-only signature
            # is genuine but does not satisfy the policy (use
            # --classical for the classical gate).
            typer.echo(
                f"UNVERIFIABLE  classical-only signature does not "
                f"satisfy the default PQ-required policy for {path}",
                err=True)
            raise typer.Exit(1)
        typer.echo(f"VALID  {path}  (signer: {doc.signature.signer[:40]})")
    except InvalidSignature:
        typer.echo(f"INVALID  signature verification failed for {path}", err=True)
        raise typer.Exit(1)
    except Exception as e:
        typer.echo(f"ERROR  {e}", err=True)
        raise typer.Exit(1)


@app.command()
def sidecar(
    port: int = typer.Option(8000, "--port", "-p", help="Port to run the sidecar HTTP server on"),
    upstream: str = typer.Option(None, "--upstream", "-u", help="Optional upstream LLM provider URL for reverse proxy mode"),
    policy: Path = typer.Option(None, "--policy", help="Path to JSON policy file"),
    keystore: Path = typer.Option(None, "--keystore", help="Path to SPIFKeyStore directory"),
    crl_url: str = typer.Option(None, "--crl-url", help="Optional URL to fetch CRL from (overrides policy crl_check.endpoint)"),
):
    """Start the SPIF policy enforcement and key revocation HTTP sidecar."""
    import logging
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    from .sidecar import start_sidecar
    typer.echo(f"Starting SPIF Sidecar on port {port}...")
    try:
        start_sidecar(
            port=port,
            upstream_url=upstream,
            policy_path=policy,
            keystore_dir=keystore,
            crl_url=crl_url,
        )
    except Exception as e:
        typer.echo(f"ERROR: {e}", err=True)
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
