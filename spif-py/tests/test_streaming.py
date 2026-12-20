"""Tests for SIF streaming (SSIF protocol)."""

from __future__ import annotations

import pytest

from spif import SPIFDocument, Node, Distribution, Provenance, TraceStep
from spif.streaming import SPIFStreamWriter, SPIFStreamReader, iter_events
from spif.reader import SPIFReader, SPIFChecksumError, SPIFFormatError
from spif.format import CHUNK_PARTIAL_TEXT, FLAG_STREAMING, MAGIC, FORMAT_VERSION


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal_node() -> Node:
    return Node(
        id="n1",
        type="fact",
        value="The sky is blue.",
        confidence=Distribution(mean=0.97, var=0.01, shape="point",
                                semantics="factual_accuracy"),
    )


def _minimal_doc() -> SPIFDocument:
    return SPIFDocument(
        payload=[_minimal_node()],
        provenance=None,
        semantic=None,
        trace=[],
        trace_method="post-hoc",
        alternatives=[],
        delta=None,
        signature=None,
        signatures=[],
    )


def _prov() -> Provenance:
    return Provenance(
        source_model="claude-sonnet-4-6",
        model_version="claude-sonnet-4-6",
        temperature=0.7,
        input_hash="a" * 64,
        context_ref="",
        timestamp_ms=1712000000000,
    )


def _stream_doc(doc: SPIFDocument, tokens: list[str] | None = None,
                prov: Provenance | None = None) -> bytes:
    """Produce a complete streaming SIF document as bytes."""
    writer = SPIFStreamWriter()
    parts = [writer.open(prov)]
    for tok in (tokens or ["hello", " world"]):
        # Name the payload node the partials belong to (was hardcoded
        # "n1", which diverged from the "main"-node doc in
        # test_partial_text_reconstruction_matches_payload).
        parts.append(writer.partial_text(tok, node_id=doc.payload[0].id))
    parts.append(writer.commit(doc))
    return b"".join(parts)


# ---------------------------------------------------------------------------
# Wire format basics
# ---------------------------------------------------------------------------

class TestStreamWireFormat:
    def test_open_starts_with_sif_magic(self):
        writer = SPIFStreamWriter()
        header = writer.open()
        assert header[:len(MAGIC)] == MAGIC

    def test_open_sets_streaming_flag(self):
        writer = SPIFStreamWriter()
        header = writer.open()
        flags_byte = header[len(MAGIC) + 1]  # VERSION at +0, FLAGS at +1
        assert flags_byte & FLAG_STREAMING, "FLAG_STREAMING must be set in header"

    def test_partial_text_uses_chunk_type_0x10(self):
        writer = SPIFStreamWriter()
        writer.open()
        chunk = writer.partial_text("hi")
        assert chunk[0] == CHUNK_PARTIAL_TEXT

    def test_complete_stream_is_valid_sif(self):
        """A full stream (open + partials + commit) must be readable by SPIFReader."""
        data = _stream_doc(_minimal_doc(), tokens=["The sky ", "is blue."])
        doc = SPIFReader().decode(data)
        assert doc.payload[0].id == "n1"

    def test_stream_with_provenance(self):
        prov = _prov()
        data = _stream_doc(_minimal_doc(), prov=prov)
        doc = SPIFReader().decode(data)
        assert doc.provenance is not None
        assert doc.provenance.source_model == "claude-sonnet-4-6"
        assert doc.provenance.timestamp_ms == 1712000000000

    def test_zero_partial_chunks_still_valid(self):
        """commit() with no partial_text() calls must produce valid SIF."""
        writer = SPIFStreamWriter()
        parts = [writer.open(), writer.commit(_minimal_doc())]
        data = b"".join(parts)
        doc = SPIFReader().decode(data)
        assert doc.payload

    def test_open_twice_raises(self):
        writer = SPIFStreamWriter()
        writer.open()
        with pytest.raises(RuntimeError, match="open()"):
            writer.open()

    def test_commit_twice_raises(self):
        writer = SPIFStreamWriter()
        writer.open()
        writer.commit(_minimal_doc())
        with pytest.raises(RuntimeError, match="commit()"):
            writer.commit(_minimal_doc())

    def test_partial_after_commit_raises(self):
        writer = SPIFStreamWriter()
        writer.open()
        writer.commit(_minimal_doc())
        with pytest.raises(RuntimeError):
            writer.partial_text("oops")


# ---------------------------------------------------------------------------
# Checksum integrity
# ---------------------------------------------------------------------------

class TestStreamChecksum:
    def test_tampered_byte_detected(self):
        data = bytearray(_stream_doc(_minimal_doc()))
        # Flip a bit inside the stored checksum (last 32 bytes)
        data[-1] ^= 0xFF
        with pytest.raises(Exception):  # SPIFChecksumError or SPIFFormatError
            SPIFReader().decode(bytes(data))

    def test_truncated_stream_rejected(self):
        data = _stream_doc(_minimal_doc())
        # Strip the checksum chunk (last 37 bytes)
        with pytest.raises(SPIFFormatError, match="CHECKSUM"):
            SPIFReader().decode(data[:-37])

    def test_partial_chunks_covered_by_checksum(self):
        """Modifying a PARTIAL_TEXT chunk must invalidate the checksum."""
        data = bytearray(_stream_doc(_minimal_doc(), tokens=["secret"]))
        # Find the PARTIAL_TEXT chunk (type 0x10) and corrupt its payload
        pos = len(MAGIC) + 2
        while pos + 5 < len(data):
            ct = data[pos]
            clen = int.from_bytes(data[pos + 1:pos + 5], "big")
            if ct == CHUNK_PARTIAL_TEXT:
                data[pos + 5] ^= 0x01  # corrupt first byte of CBOR payload
                break
            pos += 5 + clen
        with pytest.raises(Exception):
            SPIFReader().decode(bytes(data))


# ---------------------------------------------------------------------------
# Stream reader events
# ---------------------------------------------------------------------------

class TestSPIFStreamReader:
    def test_opened_event_fired(self):
        data = _stream_doc(_minimal_doc(), tokens=["hi"])
        events = list(iter_events(data))
        types = [e.type for e in events]
        assert "opened" in types

    def test_partial_text_events_emitted(self):
        tokens = ["The sky ", "is ", "blue."]
        data = _stream_doc(_minimal_doc(), tokens=tokens)
        events = list(iter_events(data))
        partial = [e for e in events if e.type == "partial_text"]
        assert len(partial) == len(tokens)
        assert [e.text for e in partial] == tokens

    def test_partial_text_seq_monotonic(self):
        tokens = ["a", "b", "c", "d"]
        data = _stream_doc(_minimal_doc(), tokens=tokens)
        events = [e for e in iter_events(data) if e.type == "partial_text"]
        seqs = [e.seq for e in events]
        assert seqs == sorted(seqs)
        assert seqs == list(range(len(tokens)))

    def test_verified_event_fires_at_end(self):
        # Partials must reconstruct the payload value (partial/payload
        # binding, 2026-11-14) — the token is the full payload text.
        data = _stream_doc(_minimal_doc(), tokens=["The sky is blue."])
        events = list(iter_events(data))
        verified = [e for e in events if e.type == "verified"]
        assert len(verified) == 1

    def test_verified_event_contains_document(self):
        doc = _minimal_doc()
        data = _stream_doc(doc, tokens=["The sky is blue."])
        events = list(iter_events(data))
        verified = next(e for e in events if e.type == "verified")
        assert verified.document is not None
        assert verified.document.payload[0].id == "n1"

    def test_no_events_after_verified(self):
        # Honest partials (see test_verified_event_fires_at_end).
        data = _stream_doc(_minimal_doc(), tokens=["The sky is blue."])
        reader = SPIFStreamReader()
        all_events = reader.feed(data)
        # reader is done; further feed calls return nothing
        assert reader.done()
        assert reader.feed(b"garbage") == []

    def test_incremental_feed_same_as_bulk(self):
        """Feeding one byte at a time must produce the same events as one bulk feed."""
        data = _stream_doc(_minimal_doc(), tokens=["tok1", "tok2"])

        bulk_reader = SPIFStreamReader()
        bulk_events = bulk_reader.feed(data)

        byte_reader = SPIFStreamReader()
        byte_events = []
        for byte in data:
            byte_events.extend(byte_reader.feed(bytes([byte])))

        assert [e.type for e in bulk_events] == [e.type for e in byte_events]
        assert [e.text for e in bulk_events if e.type == "partial_text"] == \
               [e.text for e in byte_events if e.type == "partial_text"]

    def test_invalid_magic_emits_error_event(self):
        data = bytearray(_stream_doc(_minimal_doc()))
        data[0] = 0x00  # corrupt magic
        reader = SPIFStreamReader()
        events = reader.feed(bytes(data))
        error_events = [e for e in events if e.type == "error"]
        assert error_events, "expected an error event for bad magic"
        assert reader.done()

    def test_ordinary_sif_file_readable_by_stream_reader(self):
        """A non-streaming SIF file must still fire 'opened' and 'verified'."""
        from spif import SPIFWriter
        doc = _minimal_doc()
        data = SPIFWriter().encode(doc)
        events = list(iter_events(data))
        types = [e.type for e in events]
        assert "opened" in types
        assert "verified" in types
        assert "partial_text" not in types


# ---------------------------------------------------------------------------
# Document fidelity through stream
# ---------------------------------------------------------------------------

class TestStreamDocumentFidelity:
    def test_trace_survives_stream(self):
        doc = SPIFDocument(
            payload=[_minimal_node()],
            trace=[
                TraceStep(id="s0", type="hypothesis", content="initial",
                          confidence=Distribution(mean=0.8, var=0.05,
                                                  shape="gaussian", semantics="epistemic"),
                          deps=[], alternatives=[]),
                TraceStep(id="s1", type="conclusion", content="final",
                          confidence=Distribution(mean=0.95, var=0.01,
                                                  shape="gaussian", semantics="epistemic"),
                          deps=["s0"], alternatives=[]),
            ],
            trace_method="live",
            provenance=None, semantic=None, alternatives=[],
            delta=None, signature=None, signatures=[],
        )
        data = _stream_doc(doc, tokens=["result"])
        restored = SPIFReader().decode(data)
        assert len(restored.trace) == 2
        assert restored.trace[1].deps == ["s0"]
        assert restored.trace_method == "live"

    def test_many_tokens_fidelity(self):
        words = [f"word{i} " for i in range(200)]
        full_text = "".join(words)
        doc = SPIFDocument(
            payload=[Node(id="r", type="text", value=full_text,
                          confidence=Distribution.certain("epistemic"))],
            provenance=_prov(),
            semantic=None, trace=[], trace_method="post-hoc",
            alternatives=[], delta=None, signature=None, signatures=[],
        )
        data = _stream_doc(doc, tokens=words)
        restored = SPIFReader().decode(data)
        assert restored.payload[0].value == full_text

    def test_require_signature_unsigned_emits_error(self):
        """SPIFStreamReader(require_signature=True) must reject unsigned documents."""
        data = _stream_doc(_minimal_doc(), tokens=["hello"])
        reader = SPIFStreamReader(require_signature=True)
        events = reader.feed(data)
        error_events = [e for e in events if e.type == "error"]
        assert error_events, "expected an error event for unsigned document"
        assert "unsigned" in error_events[0].error.lower() or \
               "signature" in error_events[0].error.lower()
        assert reader.done()

    def test_require_signature_false_accepts_unsigned(self):
        """SPIFStreamReader(require_signature=False) (default) must accept unsigned documents."""
        # Honest partials (see test_verified_event_fires_at_end).
        data = _stream_doc(_minimal_doc(), tokens=["The sky is blue."])
        reader = SPIFStreamReader(require_signature=False)
        events = reader.feed(data)
        verified = [e for e in events if e.type == "verified"]
        assert verified, "expected a verified event for unsigned document with default reader"

    def test_require_signature_real_fixture(self):
        """resumability_study.sif is unsigned — strict reader must reject it via stream."""
        import pathlib
        sif_path = pathlib.Path(__file__).parent.parent / "experiments" / "resumability_study.spif"
        if not sif_path.exists():
            pytest.skip("resumability_study.spif not present (generated by live experiment script, not committed)")
        data = sif_path.read_bytes()
        reader = SPIFStreamReader(require_signature=True)
        events = reader.feed(data)
        error_events = [e for e in events if e.type == "error"]
        assert error_events, "unsigned real fixture must fail strict streaming reader"

    def test_partial_text_reconstruction_matches_payload(self):
        """
        The concatenation of partial_text events must equal the payload
        value (for single-node text documents where the adapter assembles them).
        """
        tokens = ["The ", "sky ", "is ", "blue."]
        full = "".join(tokens)
        doc = SPIFDocument(
            payload=[Node(id="main", type="text", value=full,
                          confidence=Distribution.certain("epistemic"))],
            provenance=None, semantic=None, trace=[], trace_method="post-hoc",
            alternatives=[], delta=None, signature=None, signatures=[],
        )
        data = _stream_doc(doc, tokens=tokens, prov=None)
        events = list(iter_events(data))

        partial_texts = [e.text for e in events if e.type == "partial_text"]
        assert "".join(partial_texts) == full

        verified = next(e for e in events if e.type == "verified")
        assert verified.document.payload[0].value == full


# ---------------------------------------------------------------------------
# Resume protocol
# ---------------------------------------------------------------------------

from spif.streaming import _make_resume_token, _parse_resume_token


class TestResumeToken:
    """Unit tests for resume token encode/decode."""

    def test_roundtrip(self):
        token = _make_resume_token(42, b"\xab" * 32)
        seq, body_hash = _parse_resume_token(token)
        assert seq == 42
        assert body_hash == b"\xab" * 32

    def test_zero_seq(self):
        token = _make_resume_token(0, b"\x00" * 32)
        seq, body_hash = _parse_resume_token(token)
        assert seq == 0
        assert body_hash == b"\x00" * 32

    def test_max_seq(self):
        token = _make_resume_token(0xFFFFFFFF, b"\xff" * 32)
        seq, _ = _parse_resume_token(token)
        assert seq == 0xFFFFFFFF

    def test_malformed_base64_raises(self):
        with pytest.raises(ValueError, match="base64"):
            _parse_resume_token("!!!not-base64!!!")

    def test_wrong_length_raises(self):
        import base64
        short = base64.urlsafe_b64encode(b"\x00" * 10).decode()
        with pytest.raises(ValueError, match="36 bytes"):
            _parse_resume_token(short)

    def test_token_is_urlsafe(self):
        """Token must not contain + or / (urlsafe base64)."""
        token = _make_resume_token(999, b"\xff\xfe\xfd" * 10 + b"\x00\x00")
        assert "+" not in token
        assert "/" not in token


class TestResumeTokenFromWriter:
    """resume_token() on the writer."""

    def test_resume_token_before_commit(self):
        writer = SPIFStreamWriter()
        writer.open()
        writer.partial_text("hello")
        writer.partial_text(" world")
        token = writer.resume_token()
        assert isinstance(token, str)
        seq, body_hash = _parse_resume_token(token)
        assert seq == 2  # two partial_text calls
        assert len(body_hash) == 32

    def test_resume_token_before_open_raises(self):
        writer = SPIFStreamWriter()
        with pytest.raises(RuntimeError):
            writer.resume_token()

    def test_resume_token_reflects_seq(self):
        writer = SPIFStreamWriter()
        writer.open()
        t0 = writer.resume_token()
        seq0, _ = _parse_resume_token(t0)
        writer.partial_text("a")
        t1 = writer.resume_token()
        seq1, _ = _parse_resume_token(t1)
        assert seq1 == seq0 + 1

    def test_resume_token_hash_changes_with_body(self):
        w1 = SPIFStreamWriter()
        w1.open()
        w1.partial_text("aaa")
        t1 = w1.resume_token()
        _, h1 = _parse_resume_token(t1)

        w2 = SPIFStreamWriter()
        w2.open()
        w2.partial_text("bbb")
        t2 = w2.resume_token()
        _, h2 = _parse_resume_token(t2)

        assert h1 != h2


class TestStreamResume:
    """Integration tests for the full resume protocol."""

    def _make_stream_and_resume(self, tokens: list[str], break_after: int):
        """
        Simulate a dropped connection mid-stream.

        Returns:
            resume_token: the token the consumer holds
            original_doc: the SPIFDocument that was being streamed
        """
        doc = _minimal_doc()
        writer = SPIFStreamWriter()
        parts = [writer.open()]
        for i, tok in enumerate(tokens):
            parts.append(writer.partial_text(tok))
            if i + 1 == break_after:
                resume_token = writer.resume_token()
                break
        # Connection dropped — return what the consumer confirmed
        return resume_token, doc, tokens

    def _genuine_leg(self, n_partials: int):
        """A genuine first leg of n_partials partials.
        Returns (prefix_bytes, token) with the token's seq == n_partials.
        Prefix-bytes update (§10.5): a resumed writer can only be
        constructed from a real leg's bytes + token."""
        w1 = SPIFStreamWriter()
        leg = [w1.open()]
        for i in range(n_partials):
            leg.append(w1.partial_text(f"tok{i}"))
        return b"".join(leg), w1.resume_token()

    def test_resume_emits_stream_resume_chunk(self):
        """Writer created with resume_from must include STREAM_RESUME chunk."""
        from spif.format import CHUNK_STREAM_RESUME, MAGIC
        import struct

        prefix, token = self._genuine_leg(3)
        writer = SPIFStreamWriter(resume_from=token, resume_prefix_bytes=prefix)
        header_bytes = writer.open()

        # Scan for CHUNK_STREAM_RESUME in the emitted bytes
        pos = len(MAGIC) + 2
        found = False
        while pos + 5 <= len(header_bytes):
            ct = header_bytes[pos]
            clen = struct.unpack_from(">I", header_bytes, pos + 1)[0]
            if ct == CHUNK_STREAM_RESUME:
                found = True
                break
            pos += 5 + clen
        assert found, "STREAM_RESUME chunk not found in resumed stream header"

    def test_resume_chunk_sets_seq_in_writer(self):
        """Writer initialized with resume_from picks up seq from resume point."""
        prefix, token = self._genuine_leg(5)
        writer = SPIFStreamWriter(resume_from=token, resume_prefix_bytes=prefix)
        writer.open()
        # Tokens 0..4 are already confirmed — partial_text calls with lower seqs return empty
        assert writer.partial_text("pre0") == b""
        assert writer.partial_text("pre1") == b""
        assert writer.partial_text("pre2") == b""
        assert writer.partial_text("pre3") == b""
        assert writer.partial_text("pre4") == b""
        # Seq 5 and above are new — must produce non-empty bytes
        chunk = writer.partial_text("new")
        assert len(chunk) > 0

    def test_resumed_stream_is_not_standalone_readable(self):
        """Contract (SPIF-STREAM-RESUME-CROSSSTREAM-001, Jim's call
        2026-12-13, construction amended 2026-12-19): a resumed
        stream's CHECKSUM is chained to the original stream's prefix
        BYTES (§10.5 step 5), so a plain SPIFReader fails closed on
        it; only a reader holding the consumer's token AND those
        bytes verifies it.

        Replaces test_resumed_stream_is_valid_spif, which asserted the
        dropped standalone-readability contract.  Fixture note: partials
        name the payload node ("n1") and reconstruct its value, so the
        stream reader's partial/payload binding is satisfied and the
        checksum chain alone decides the verdicts below.
        """
        tokens = ["The sky ", "is ", "blue."]
        doc = _minimal_doc()

        # First stream: 2 tokens, then drop
        writer1 = SPIFStreamWriter()
        leg = [writer1.open()]
        leg.append(writer1.partial_text(tokens[0], node_id="n1"))
        leg.append(writer1.partial_text(tokens[1], node_id="n1"))
        prefix = b"".join(leg)
        resume_token = writer1.resume_token()

        # Second stream: resume from seq=2, replay all tokens (writer skips 0,1)
        writer2 = SPIFStreamWriter(resume_from=resume_token,
                                   resume_prefix_bytes=prefix)
        parts = [writer2.open()]
        for tok in tokens:
            chunk = writer2.partial_text(tok, node_id="n1")
            if chunk:  # may be empty for already-confirmed tokens
                parts.append(chunk)
        parts.append(writer2.commit(doc))
        resumed_bytes = b"".join(parts)

        # Standalone readability is gone by design: fail closed.
        with pytest.raises(SPIFChecksumError):
            SPIFReader().decode(resumed_bytes)

        # The stream reader holding the token AND the prefix bytes
        # verifies the chained checksum.
        events = list(iter_events(resumed_bytes, resume_token=resume_token,
                                  resume_prefix_bytes=prefix))
        verified = [e for e in events if e.type == "verified"]
        assert len(verified) == 1
        assert verified[0].document.payload[0].id == "n1"
        assert verified[0].document.payload[0].value == "The sky is blue."

        # A document reader given the prefix bytes explicitly (the
        # streaming commit path's construction) also verifies it.
        restored = SPIFReader(checksum_prefix_bytes=prefix).decode(resumed_bytes)
        assert restored.payload[0].id == "n1"

    def test_stream_reader_fires_resumed_event(self):
        """SPIFStreamReader must emit 'resumed' event when STREAM_RESUME chunk is seen."""
        prefix, token = self._genuine_leg(3)
        writer = SPIFStreamWriter(resume_from=token, resume_prefix_bytes=prefix)
        doc = _minimal_doc()
        parts = [writer.open()]
        parts.append(writer.commit(doc))
        data = b"".join(parts)

        # Binding (2026-11-14, prefix bytes added 2026-12-19): the
        # reader must hold the consumer's stored token AND the prefix
        # bytes it covers — here, the same pair the writer resumed from.
        events = list(iter_events(data, resume_token=token,
                                  resume_prefix_bytes=prefix))
        resumed_events = [e for e in events if e.type == "resumed"]
        assert len(resumed_events) == 1
        assert resumed_events[0].seq == 3

    def test_resumed_event_contains_token(self):
        """The 'resumed' event must carry a valid resume_token string."""
        prefix, token = self._genuine_leg(7)
        writer = SPIFStreamWriter(resume_from=token, resume_prefix_bytes=prefix)
        parts = [writer.open(), writer.commit(_minimal_doc())]
        data = b"".join(parts)

        # Binding: see test_stream_reader_fires_resumed_event.
        events = list(iter_events(data, resume_token=token,
                                  resume_prefix_bytes=prefix))
        resumed = next(e for e in events if e.type == "resumed")
        assert resumed.resume_token != ""
        seq, _ = _parse_resume_token(resumed.resume_token)
        assert seq == 7

    def test_no_resume_chunk_in_fresh_stream(self):
        """A fresh (non-resumed) stream must not emit a STREAM_RESUME chunk."""
        from spif.format import CHUNK_STREAM_RESUME, MAGIC
        import struct

        writer = SPIFStreamWriter()
        parts = [writer.open(), writer.commit(_minimal_doc())]
        data = b"".join(parts)

        pos = len(MAGIC) + 2
        found = False
        while pos + 5 <= len(data):
            ct = data[pos]
            clen = struct.unpack_from(">I", data, pos + 1)[0]
            if ct == CHUNK_STREAM_RESUME:
                found = True
                break
            pos += 5 + clen
        assert not found

    def test_invalid_resume_token_raises_on_construction(self):
        with pytest.raises(ValueError):
            SPIFStreamWriter(resume_from="not-a-valid-token!!!")


class TestCrossStreamResumeBinding:
    """SPIF-STREAM-RESUME-CROSSSTREAM-001 (2026-12-13): a resume token
    binds the continuation to the stream it was issued for.

    Converted from the adversarial loop probe
    (evidence/2026-12-13-1922/spif/streamTransplantProbe.py): the
    controls and the genuine-resume leg are the probe's own, fed in
    7-byte pieces exactly as the probe feeds them.  The cross-stream
    leg is converted in its claim-transplant form — stream B built
    under B's own token, with A's (seq, body_hash) claim transplanted
    into its STREAM_RESUME chunk and the trailer CHECKSUM recomputed
    in the plain form over the transplanted bytes (the strongest
    claim transplant the pre-chain reader accepted) — which the
    chained checksum rejects because the reader verifies the chain
    against its OWN held prefix bytes, never the chunk's claim.
    Prefix-bytes update (2026-12-19): producers and readers hold the
    prefix bytes alongside each token, per amended SPEC §10.5.
    """

    A_TOK = ["The sky ", "is blue."]
    A_VAL = "The sky is blue."
    B_TOK = ["Forged ", "payload wins."]
    B_VAL = "Forged payload wins."

    @staticmethod
    def _doc(value):
        return SPIFDocument(payload=[Node(id="n1", type="fact", value=value,
            confidence=Distribution(mean=0.97, var=0.01, shape="point",
                                    semantics="factual_accuracy"))],
            provenance=None, semantic=None, trace=[], trace_method="post-hoc",
            alternatives=[], delta=None, signature=None, signatures=[])

    @staticmethod
    def _stream(tokens, value, resume_from=None, resume_prefix_bytes=None):
        w = SPIFStreamWriter(resume_from=resume_from,
                             resume_prefix_bytes=resume_prefix_bytes)
        parts = [w.open()]
        for t in tokens:
            c = w.partial_text(t, node_id="n1")
            if c:
                parts.append(c)
        parts.append(w.commit(TestCrossStreamResumeBinding._doc(value)))
        return b"".join(parts)

    @staticmethod
    def _feed(data, **kw):
        r = SPIFStreamReader(**kw)
        evs = []
        for i in range(0, len(data), 7):  # odd feed boundaries, as the probe
            evs += r.feed(data[i:i + 7])
        return evs

    @staticmethod
    def _token(tokens):
        """(token, prefix_bytes) from a genuine first leg over tokens[0]."""
        w = SPIFStreamWriter()
        leg = [w.open(), w.partial_text(tokens[0], node_id="n1")]
        return w.resume_token(), b"".join(leg)

    def test_control_stream_a_verifies(self):
        evs = self._feed(self._stream(self.A_TOK, self.A_VAL))
        vers = [e for e in evs if e.type == "verified"]
        assert len(vers) == 1
        assert vers[0].document.payload[0].value == self.A_VAL

    def test_control_stream_b_verifies(self):
        evs = self._feed(self._stream(self.B_TOK, self.B_VAL))
        vers = [e for e in evs if e.type == "verified"]
        assert len(vers) == 1
        assert vers[0].document.payload[0].value == self.B_VAL

    def test_genuine_resume_of_a_verifies(self):
        token_a, prefix_a = self._token(self.A_TOK)
        evs = self._feed(self._stream(self.A_TOK, self.A_VAL,
                                      resume_from=token_a,
                                      resume_prefix_bytes=prefix_a),
                         resume_token=token_a, resume_prefix_bytes=prefix_a)
        vers = [e for e in evs if e.type == "verified"]
        assert len(vers) == 1
        assert vers[0].document.payload[0].value == self.A_VAL

    def test_cross_stream_claim_transplant_does_not_verify(self):
        import hashlib
        import struct
        from spif.format import CHUNK_CHECKSUM, CHUNK_STREAM_RESUME
        from spif.reader import _cbor_load
        from spif.streaming import _parse_resume_token
        from spif.writer import _chunk, _raw_chunk

        token_a, prefix_a = self._token(self.A_TOK)
        token_b, prefix_b = self._token(self.B_TOK)
        _, hash_a = _parse_resume_token(token_a)
        data_b = self._stream(self.B_TOK, self.B_VAL, resume_from=token_b,
                              resume_prefix_bytes=prefix_b)

        # Transplant A's claim into B's STREAM_RESUME chunk, then
        # recompute the trailer CHECKSUM in the plain (pre-chain) form
        # over the transplanted bytes — an unkeyed checksum offers no
        # resistance to recomputation, and this is the strongest form
        # of the transplant: every check the old reader ran (claim
        # match, plain checksum, suffix binding) passes on it.  The
        # chained checksum must be what refuses it now.
        pos = len(MAGIC) + 2
        body_parts = [data_b[:pos]]
        while pos + 5 <= len(data_b):
            ct = data_b[pos]
            ln = struct.unpack_from(">I", data_b, pos + 1)[0]
            raw = data_b[pos:pos + 5 + ln]
            if ct == CHUNK_STREAM_RESUME:
                d = _cbor_load(raw[5:], "STREAM_RESUME")
                raw = _chunk(CHUNK_STREAM_RESUME,
                             {"seq": d["seq"], "body_hash": hash_a},
                             fast=True)
            if ct != CHUNK_CHECKSUM:
                body_parts.append(raw)
            pos += 5 + ln
        body = b"".join(body_parts)
        forged = body + _raw_chunk(
            CHUNK_CHECKSUM, hashlib.sha256(body).digest())

        evs = self._feed(forged, resume_token=token_a,
                         resume_prefix_bytes=prefix_a)
        assert any(e.type == "resumed" for e in evs)  # claim was accepted
        assert not any(e.type == "verified" for e in evs)
        assert any(e.type == "error" for e in evs)


class TestStreamDecoderOrderingGaps:
    """SPIFStreamReader._dispatch() now enforces per-node_id seq
    monotonicity for PARTIAL_TEXT chunks — out-of-order and duplicate seq
    values raise a StreamEvent(type="error") and end the stream, instead
    of being accepted silently."""

    @staticmethod
    def _chunk(chunk_type: int, payload: bytes) -> bytes:
        import struct
        return struct.pack(">BI", chunk_type, len(payload)) + payload

    def test_out_of_order_seq_rejected(self):
        import cbor2

        data = MAGIC + bytes([1, 0])
        data += self._chunk(CHUNK_PARTIAL_TEXT, cbor2.dumps({"node_id": "main", "text": "B", "seq": 5}))
        data += self._chunk(CHUNK_PARTIAL_TEXT, cbor2.dumps({"node_id": "main", "text": "A", "seq": 1}))

        events = SPIFStreamReader().feed(data)
        assert [e.type for e in events] == ["opened", "partial_text", "error"]
        assert "out-of-order" in events[-1].error

    def test_duplicate_seq_chunk_rejected(self):
        import cbor2

        data = MAGIC + bytes([1, 0])
        data += self._chunk(CHUNK_PARTIAL_TEXT, cbor2.dumps({"node_id": "main", "text": "A", "seq": 1}))
        data += self._chunk(CHUNK_PARTIAL_TEXT, cbor2.dumps({"node_id": "main", "text": "A", "seq": 1}))

        events = SPIFStreamReader().feed(data)
        texts = [e.text for e in events if e.type == "partial_text"]
        assert texts == ["A"]
        assert events[-1].type == "error"
