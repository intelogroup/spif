"""Documents with a valid checksum but malformed chunk contents must raise
SPIFError subclasses, never raw AttributeError/TypeError."""
import hashlib
import random
import struct
import warnings
from pathlib import Path

import pytest

from spif.reader import (CHUNK_CHECKSUM, MAGIC, SPIFError, SPIFReader)

FIXTURES = sorted((Path(__file__).parents[2] / "examples" / "fixtures").glob("*.spif"))


def _split(b):
    off = len(MAGIC) + 2
    chunks = []
    while off + 5 <= len(b):
        t, n = struct.unpack_from(">BI", b, off)
        chunks.append((t, bytearray(b[off + 5: off + 5 + n])))
        off += 5 + n
    return b[: len(MAGIC) + 2], chunks


def _build(head, chunks):
    out = bytearray(head)
    for t, d in chunks:
        if t != CHUNK_CHECKSUM:
            out += struct.pack(">BI", t, len(d)) + d
    out += struct.pack(">BI", CHUNK_CHECKSUM, 32) + hashlib.sha256(bytes(out)).digest()
    return bytes(out)


@pytest.mark.skipif(not FIXTURES, reason="fixtures missing")
def test_resealed_mutations_only_raise_spif_errors():
    rng = random.Random(1234)
    reader = SPIFReader()
    seeds = [f.read_bytes() for f in FIXTURES]
    junk = [b"\x01", b"\x41\x00", b"\x80", b"\xf6", b"\xc0\x00", b"\xa1\x00\x00", b"\x1b" + b"\xff" * 8]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for _ in range(3000):
            head, chunks = _split(rng.choice(seeds))
            cand = [c for c in chunks if c[0] != CHUNK_CHECKSUM and c[1]]
            c = rng.choice(cand)
            if rng.random() < 0.5:
                c[1][:] = rng.choice(junk)
            else:
                c[1][rng.randrange(len(c[1]))] = rng.randrange(256)
            try:
                reader.decode(_build(head, chunks))
            except SPIFError:
                pass
