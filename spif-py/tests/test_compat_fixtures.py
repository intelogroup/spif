from __future__ import annotations

import json

import pytest

from compat.generate_compat_fixtures import generate_fixtures
from spif.reader import SPIFReader, SPIFChecksumError
from spif.streaming import iter_events


def test_generate_fixtures_is_deterministic(tmp_path):
    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"

    manifest1 = generate_fixtures(out1)
    manifest2 = generate_fixtures(out2)

    assert manifest1 == manifest2

    files1 = sorted(p.name for p in out1.glob("*.spif"))
    files2 = sorted(p.name for p in out2.glob("*.spif"))
    assert files1 == files2

    for name in files1:
        assert (out1 / name).read_bytes() == (out2 / name).read_bytes()


def test_fixture_manifest_matches_fixture_bytes(tmp_path):
    out = tmp_path / "fixtures"
    manifest = generate_fixtures(out)
    by_name = {entry["name"]: entry for entry in manifest["fixtures"]}

    assert set(by_name) == {
        "minimal_unsigned",
        "signed_single",
        "multisig",
        "compressed",
        "unknown_chunk",
        "tool_chain",
        "streaming",
        "resumed_streaming",
        "large_compressed_1mb",
    }

    reader = SPIFReader()

    for name, entry in by_name.items():
        path = out / entry["filename"]
        data = path.read_bytes()
        features = entry["features"]

        if features.get("resumed"):
            # Contract (SPIF-STREAM-RESUME-CROSSSTREAM-001, §10.5
            # step 5): a resumed stream's CHECKSUM is chained to the
            # original stream's prefix BYTES, so the plain document
            # reader fails closed on it; the document is recovered
            # through the stream reader holding the token and the
            # prefix bytes below.
            with pytest.raises(SPIFChecksumError):
                reader.decode(data)
            doc = None
        else:
            doc = reader.decode(data)

        if doc is not None:
            assert entry["payload_count"] == len(doc.payload)
            assert entry["trace_count"] == len(doc.trace)
        assert entry["bytes"] == len(data)

        if not features.get("resumed"):
            # (Skipped for the resumed fixture: verify_signature decodes
            # through the plain reader, which fails closed on the
            # chained checksum before any signature check.)
            if features["signed"]:
                assert reader.verify_signature(data) is True
            else:
                assert reader.verify_signature(data) is False

        if features.get("streaming"):
            if features.get("resumed"):
                # Verify through the consumer's stored token AND the
                # prefix bytes it covers (both recorded in the manifest
                # features): the chained checksum is computed from the
                # bytes, and the verified event carries the full
                # document for the count assertions.
                events = list(iter_events(
                    data, resume_token=entry["features"]["resume_token"],
                    resume_prefix_bytes=bytes.fromhex(
                        features["resume_prefix_hex"])))
                assert any(event.type == "verified" for event in events)
                verified_doc = next(
                    event.document for event in events
                    if event.type == "verified")
                assert entry["payload_count"] == len(verified_doc.payload)
                assert entry["trace_count"] == len(verified_doc.trace)
                resumed = [event for event in events if event.type == "resumed"]
                assert resumed
                assert resumed[0].seq == features["resume_seq"]
            else:
                # Legacy cross-language fixtures predate resume-token
                # binding (the Rust reader has no binding at all); the
                # fixture's subject is byte-level compatibility, so the
                # stream reader uses the explicit legacy opt-in.
                events = list(iter_events(data, allow_unbound_resume=True))
                assert any(event.type == "verified" for event in events)

    tool_doc = reader.decode((out / by_name["tool_chain"]["filename"]).read_bytes())
    assert tool_doc.payload[0].type == "tool_call"
    assert tool_doc.payload[1].type == "tool_result"
    assert tool_doc.payload[2].refs[0].node_id == "result"


def test_legacy_ref_json_files_match_manifest(tmp_path):
    out = tmp_path / "fixtures"
    manifest = generate_fixtures(out)

    for entry in manifest["fixtures"]:
        ref_path = out / f"{entry['name']}.ref.json"
        assert ref_path.exists()
        ref = json.loads(ref_path.read_text())
        assert ref == entry
