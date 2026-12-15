#!/usr/bin/env python3
"""Live smoke tests for the SPIF provider adapters and MCP tool.

Run on a machine that already has your provider keys in its environment.
Keys are only read from the environment, never printed, stored or logged.

    ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY (or GOOGLE_API_KEY)

Usage:
    cd spif-py && pip install -e ".[dev]" anthropic openai google-genai fastmcp
    python tools/live_smoke.py                 # run every check that has a key
    python tools/live_smoke.py anthropic mcp   # run selected checks only

Each check makes one small real API call (a few tokens), encodes the result
with SPIFWriter, re-reads it with SPIFReader and checks the round trip. A
check with no key is reported SKIP; exit status is 1 if any check FAILs, or
if none ran. Override models with SPIF_SMOKE_ANTHROPIC_MODEL,
SPIF_SMOKE_OPENAI_MODEL, SPIF_SMOKE_GEMINI_MODEL.
"""

from __future__ import annotations

import asyncio
import os
import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from spif import SPIFReader, SPIFWriter  # noqa: E402

PROMPT = "Reply with exactly the single word: pong"


def _roundtrip(doc) -> str:
    data = SPIFWriter().encode(doc)
    back = SPIFReader().decode(data)
    if not back.payload:
        raise AssertionError("round-tripped document has an empty payload")
    if back.content_id() != doc.content_id():
        raise AssertionError("content_id changed across encode/read")
    return f"{len(data)} bytes, {len(back.payload)} node(s)"


def _stream_roundtrip(gen) -> str:
    chunks, doc = [], None
    while True:
        try:
            chunks.append(next(gen))
        except StopIteration as stop:
            doc = stop.value
            break
    stream = b"".join(chunks)
    if not stream:
        raise AssertionError("stream produced no bytes")
    SPIFReader().decode(stream)  # streamed bytes must be a valid document
    return f"stream {len(stream)} bytes, final doc {'ok' if doc else 'missing'}"


def check_anthropic() -> str:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return "SKIP: ANTHROPIC_API_KEY not set"
    import anthropic
    from spif.adapters.anthropic_adapter import AnthropicSPIFAdapter

    model = os.environ.get("SPIF_SMOKE_ANTHROPIC_MODEL", "claude-haiku-5-5")
    ad = AnthropicSPIFAdapter(anthropic.Anthropic(), model=model, max_tokens=64)
    return f"complete: {_roundtrip(ad.complete(PROMPT))}; {_stream_roundtrip(ad.stream(PROMPT))}"


def check_openai() -> str:
    if not os.environ.get("OPENAI_API_KEY"):
        return "SKIP: OPENAI_API_KEY not set"
    import openai
    from spif.adapters.openai_adapter import OpenAISPIFAdapter

    model = os.environ.get("SPIF_SMOKE_OPENAI_MODEL", "gpt-4o-mini")
    ad = OpenAISPIFAdapter(openai.OpenAI(), model=model, max_tokens=64)
    return f"complete: {_roundtrip(ad.complete(PROMPT))}; {_stream_roundtrip(ad.stream(PROMPT))}"


def check_gemini() -> str:
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not key:
        return "SKIP: GEMINI_API_KEY / GOOGLE_API_KEY not set"
    from google import genai
    from spif.adapters.gemini_adapter import GeminiSPIFAdapter

    model = os.environ.get("SPIF_SMOKE_GEMINI_MODEL", "gemini-2.0-flash")
    ad = GeminiSPIFAdapter(genai.Client(api_key=key), model=model,
                           max_tokens=64, use_genai_sdk=True)
    return f"complete: {_roundtrip(ad.complete(PROMPT))}; {_stream_roundtrip(ad.stream(PROMPT))}"


def check_mcp() -> str:
    """No key needed: drives the FastMCP server in-process."""
    from fastmcp import Client
    import spif_mcp

    async def go():
        async with Client(spif_mcp.mcp) as c:
            tools = {t.name for t in await c.list_tools()}
            if not {"call_claude", "wrap_text"} <= tools:
                raise AssertionError(f"missing tools, got {sorted(tools)}")
            res = await c.call_tool("wrap_text", {"text": "pong", "model": "smoke"})
            return str(getattr(res, "data", res))

    out = asyncio.run(go())
    if "pong" not in out:
        raise AssertionError("wrap_text output lacks the wrapped text")
    return f"tools ok, wrap_text returned {len(out)} chars"


CHECKS = {
    "anthropic": check_anthropic,
    "openai": check_openai,
    "gemini": check_gemini,
    "mcp": check_mcp,
}


def main(argv: list[str]) -> int:
    sys.path.insert(0, str(Path(__file__).parent))  # for `import spif_mcp`
    names = argv or list(CHECKS)
    unknown = [n for n in names if n not in CHECKS]
    if unknown:
        print(f"unknown check(s): {', '.join(unknown)}; choose from {', '.join(CHECKS)}")
        return 2
    failed = ran = 0
    for name in names:
        try:
            msg = CHECKS[name]()
        except Exception as e:  # noqa: BLE001 - report every failure, keep going
            failed += 1
            ran += 1
            print(f"FAIL  {name}: {type(e).__name__}: {e}")
            if os.environ.get("SPIF_SMOKE_TRACE"):
                traceback.print_exc()
            continue
        if msg.startswith("SKIP"):
            print(f"SKIP  {name}: {msg[6:]}")
        else:
            ran += 1
            print(f"PASS  {name}: {msg}")
    if ran == 0:
        print("nothing ran: set at least one provider key")
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
