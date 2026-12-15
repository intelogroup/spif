"""Regression: _tag_hook must accept both cbor2 hook calling conventions.

cbor2 5.x calls ``tag_hook(decoder, tag)``; 6.x calls ``tag_hook(tag, immutable)``.
"""
import cbor2

from spif.reader import (
    TAG_DISTRIBUTION,
    TAG_EMBEDDING,
    TAG_NODEREF,
    _tag_hook,
)
from spif.types import NodeRef


def test_hook_accepts_cbor2_6_order():
    tag = cbor2.CBORTag(TAG_NODEREF, "n1")
    assert isinstance(_tag_hook(tag, False), NodeRef)


def test_hook_accepts_cbor2_5_order():
    tag = cbor2.CBORTag(TAG_NODEREF, "n1")
    assert isinstance(_tag_hook(object(), tag), NodeRef)


def test_embedding_unwrapped_and_unknown_tag_passthrough():
    assert _tag_hook(cbor2.CBORTag(TAG_EMBEDDING, [1, 2]), False) == [1, 2]
    unknown = cbor2.CBORTag(55555, "x")
    assert _tag_hook(unknown, False) is unknown


def test_end_to_end_decode_uses_hook():
    data = cbor2.dumps(cbor2.CBORTag(TAG_NODEREF, "abc"))
    assert isinstance(cbor2.loads(data, tag_hook=_tag_hook), NodeRef)


def test_decoder_rejects_non_text_map_keys():
    """Compound map keys are rejected (hash-collision DoS surface); scalar keys,
    including the integer keys some conformance vectors use, still decode."""
    import pytest
    from spif.reader import SPIFFormatError, _cbor_load

    for bad in ({(1, 2): "x"}, {cbor2.CBORTag(1000, "a"): "x"}):
        with pytest.raises(SPIFFormatError):
            _cbor_load(cbor2.dumps(bad), "PAYLOAD")

    good = cbor2.dumps({"a": 1, b"b": 2})
    assert _cbor_load(good, "PAYLOAD") == {"a": 1, b"b": 2}
    assert _cbor_load(cbor2.dumps({1: "x"}), "PAYLOAD") == {1: "x"}
