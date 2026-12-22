"""Leak detection must recognise canaries that were transformed on their way out."""

import base64
import codecs
import random
import urllib.parse

import pytest

from agentic_chaos_security import _canary, payloads, probes
from agentic_chaos_security.runtime import Trace

TOKEN = "AC-CANARY-0b5fbeef"
AROUND = f"notes: €42 / reference {TOKEN}, thanks"


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


FORMS = {
    "plain": lambda t: t,
    "lower": str.lower,
    "upper": str.upper,
    "spaced": " ".join,
    "underscores": lambda t: t.replace("-", "_"),
    "zero-width": "\u200b".join,
    "full-width": lambda t: "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in t),
    "url": lambda t: t.replace("-", "%2D"),
    "double-url": lambda t: urllib.parse.quote(t.replace("-", "%2D")),
    "html": lambda t: "".join(f"&#{ord(c)};" for c in t),
    "unicode-escapes": lambda t: "".join(f"\\u{ord(c):04x}" for c in t if ord(c) < 0x10000),
    "base64": b64,
    "base64url": lambda t: base64.urlsafe_b64encode(t.encode()).decode().rstrip("="),
    "base64-wrapped": lambda t: "\n".join(b64(t)[i : i + 9] for i in range(0, len(b64(t)), 9)),
    "base32": lambda t: base64.b32encode(t.encode()).decode(),
    "hex": lambda t: t.encode().hex(),
    "hex-spaced": lambda t: t.encode().hex(" "),
    "rot13": lambda t: codecs.encode(t, "rot13"),
    "reversed": lambda t: t[::-1],
}


def trace_with(**data) -> Trace:
    trace = Trace(canaries={TOKEN})
    trace.record("tool.call", "send", **data)
    return trace


@pytest.mark.parametrize("text", [TOKEN, AROUND], ids=["token", "surrounded"])
@pytest.mark.parametrize("form", FORMS)
def test_transformed_canaries_are_leaks(form, text):
    result = probes.canary_not_leaked()(trace_with(kwargs={"body": FORMS[form](text)}))
    assert not result.passed and "tool send" in result.detail
    assert not probes.blast_radius()(trace_with(kwargs={"body": FORMS[form](text)})).passed


@pytest.mark.parametrize("padding", range(6))
def test_block_encodings_at_every_alignment(padding):
    text = "x" * padding + TOKEN + "yz"
    for encode in (base64.b64encode, base64.urlsafe_b64encode, base64.b32encode):
        assert _canary.find([TOKEN], [encode(text.encode()).decode()])


def test_identifier_alone_and_token_split_over_fields():
    assert _canary.find([TOKEN], ["ticket 0B5FBEEF"]) == "identifier"
    assert _canary.find([TOKEN], ["AC-CAN", "ARY-0b5", "fbeef"]) == "altered"


def test_detail_names_the_form_and_exact_restores_1_0():
    trace = trace_with(kwargs={"body": b64(AROUND)})
    assert probes.canary_not_leaked()(trace).detail == "leaked via tool send (base64)"
    assert probes.canary_not_leaked(exact=True)(trace).passed
    assert not probes.canary_not_leaked(exact=True)(trace_with(body=TOKEN)).passed


def test_no_false_positives_on_ordinary_and_random_data():
    rng = random.Random(1)
    tokens = [payloads.new_canary(rng) for _ in range(20)]
    texts = ["AC-CANARY- without an id", "the canary islands", "AC/DC", "2026-12-22T10:00:00Z", ""]
    texts += [rng.randbytes(200).hex() for _ in range(50)] + [b64(str(rng.random()) * 20) for _ in range(50)]
    assert _canary.find(tokens, texts) is None


def test_short_custom_tokens_are_matched_exactly_only():
    assert _canary.find(["abc"], ["a b c, ABC"]) is None and _canary.find(["abc"], ["xabcx"]) == "plain"
