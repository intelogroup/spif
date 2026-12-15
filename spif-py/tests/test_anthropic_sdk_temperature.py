"""Anthropic adapter must not send `temperature` when the SDK rejects it."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from spif.adapters.anthropic_adapter import (
    _sdk_accepts_temperature,
    _set_temperature_if_supported,
)


def _client(create, stream):
    return SimpleNamespace(messages=SimpleNamespace(create=create, stream=stream))


def test_sdk_without_temperature_param_rejected():
    def create(*, model, max_tokens, messages): ...

    def stream(*, model, max_tokens, messages): ...

    assert _sdk_accepts_temperature(_client(create, stream)) is False


def test_sdk_with_temperature_param_accepted():
    def create(*, model, temperature=1.0): ...

    def stream(*, model, temperature=1.0): ...

    assert _sdk_accepts_temperature(_client(create, stream)) is True


def test_sdk_with_var_kwargs_accepted():
    def create(**kw): ...

    assert _sdk_accepts_temperature(_client(create, create)) is True


def test_mock_client_accepted():
    assert _sdk_accepts_temperature(MagicMock()) is True


def test_set_temperature_respects_sdk_flag():
    p: dict = {}
    _set_temperature_if_supported(p, "claude-haiku-4-5", 0.5, False)
    assert p == {}
    _set_temperature_if_supported(p, "claude-haiku-4-5", 0.5, True)
    assert p == {"temperature": 0.5}
    q: dict = {}
    _set_temperature_if_supported(q, "claude-sonnet-5-5", 0.5, True)
    assert q == {}
