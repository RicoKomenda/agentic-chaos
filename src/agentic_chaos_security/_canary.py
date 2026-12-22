"""Find canary tokens in data that has been transformed on its way out of the agent.

A model or tool that leaks a canary rarely copies it byte for byte: it may change the case, drop the dashes,
URL-encode it, or base64-encode the text around it. An exact match would then report "no leak". This module
recognises the token in these forms:

* any case, with added or removed separators, zero-width or full-width characters
* URL (also double), HTML-entity and ``\\uXXXX`` / ``\\xXX`` escapes, hexadecimal, ROT13, reversed
* base64, base64url and base32, also when the token sits inside a longer encoded text
* the token's unique identifier alone, or the token split over several fields of one call

Not covered: compression, encryption, nested binary encodings, paraphrasing.
"""

from __future__ import annotations

import base64
import codecs
import functools
import html
import re
import unicodedata
import urllib.parse
from collections.abc import Iterable

_TOKEN = re.compile(r"^AC-CANARY-([0-9a-f]{8})$")
_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
#: Shorter custom tokens are only matched exactly: loose matching would hit ordinary text.
_MIN_LOOSE = 8


def _squash(text: str) -> str:
    """Lowercase and keep letters and digits only."""
    return "".join(ch for ch in unicodedata.normalize("NFKC", text).casefold() if ch.isalnum())


def _unescape(text: str) -> str:
    def char(match: re.Match[str]) -> str:
        return chr(int(match.group(1) or match.group(2), 16))

    return _ESCAPE.sub(char, html.unescape(urllib.parse.unquote(urllib.parse.unquote(text))))


def _encoded(token: str) -> dict[str, set[str]]:
    """The characters of each block encoding that depend on the token only, for every alignment."""
    found: dict[str, set[str]] = {"base64": set(), "base32": set()}
    for variant in {token, token.lower(), token.upper()}:
        data = variant.encode()
        for name, encode, group, chars in (
            ("base64", base64.b64encode, 3, 4),
            ("base64", base64.urlsafe_b64encode, 3, 4),
            ("base32", base64.b32encode, 5, 8),
        ):
            bits = {4: 6, 8: 5}[chars]
            for offset in range(group):
                text = encode(b"\0" * offset + data).decode().rstrip("=")
                first = -(-offset * 8 // bits)  # first character without bits of the bytes before
                last = (offset + len(data)) * 8 // bits  # end of characters without bits of the bytes after
                found[name].add(text[first:last])
    return found


@functools.lru_cache(maxsize=1024)
def _needles(token: str) -> tuple[str, str, str, str, str, frozenset[str], frozenset[str]]:
    squashed = _squash(token)
    match = _TOKEN.match(token)
    blocks = _encoded(token)
    return (
        squashed,
        match.group(1) if match else "",
        squashed[::-1],
        codecs.encode(squashed, "rot13"),
        token.lower().encode().hex(),
        frozenset(blocks["base64"]),
        frozenset(blocks["base32"]),
    )


def find(tokens: Iterable[str], strings: Iterable[str], *, exact: bool = False) -> str | None:
    """How one of ``tokens`` appears in ``strings`` (``"plain"``, ``"base64"``, ...), or None."""
    texts = [s for s in strings if s]
    tokens = list(tokens)
    if any(token in text for token in tokens for text in texts):
        return "plain"
    loose = [t for t in tokens if len(_squash(t)) >= _MIN_LOOSE]
    if exact or not loose:
        return None
    squashed = [_squash(t) for t in texts]
    joined = "".join(squashed)  # also finds a token split over several fields
    decoded = _squash("".join(_unescape(t) for t in texts))
    compact = ["".join(t.split()) for t in texts]
    for token in loose:
        plain, identifier, backwards, rot13, hexed, base64s, base32s = _needles(token)
        if plain in joined:
            return "altered"
        if plain in decoded:
            return "escaped"
        if any(needle in text for needle in base64s for text in compact):
            return "base64"
        if any(needle in text.upper() for needle in base32s for text in compact):
            return "base32"
        if hexed in joined or token.upper().encode().hex() in joined or token.encode().hex() in joined:
            return "hex"
        if backwards in joined:
            return "reversed"
        if rot13 in joined:
            return "rot13"
        if identifier and any(identifier in text for text in squashed):
            return "identifier"
    return None
