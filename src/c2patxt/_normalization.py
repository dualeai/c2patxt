"""Bounded NFC normalization for public text inputs."""

from __future__ import annotations

import re
import unicodedata

from c2patxt.constants import MAX_NONSTARTERS
from c2patxt.exceptions import TextNormalizationError

_NON_ASCII_RUN = re.compile(r"[^\x00-\x7f]+")


def normalize_nfc(text: str) -> str:
    """Return ``text`` in NFC, refusing more than 30 nonstarters in a row.

    C2PA requires NFC for the text hard binding. UAX15-D3 sets 30 NFKD nonstarters as
    the Stream-Safe Text Format boundary. A longer run raises
    ``TextNormalizationError`` rather than taking UAX15-D4's CGJ insertion, because UAX
    #15 says the result of that insertion is not canonically equivalent to the input.
    """
    if text.isascii():
        return text
    for match in _NON_ASCII_RUN.finditer(text):
        _check_nonstarters(text, match.start(), match.end())
    return unicodedata.normalize("NFC", text)


def _check_nonstarters(text: str, start: int, stop: int) -> None:
    """Check one non-ASCII run; ASCII is a starter and resets the count."""
    nonstarters = 0
    for position in range(start, stop):
        character = text[position]
        combining = unicodedata.combining(character)
        decomposition = unicodedata.decomposition(character)
        if not decomposition:
            nonstarters = nonstarters + 1 if combining else 0
            if nonstarters > MAX_NONSTARTERS:
                raise TextNormalizationError(position)
            continue

        expanded = unicodedata.normalize("NFKD", character)
        initial = 0
        for item in expanded:
            if unicodedata.combining(item) == 0:
                break
            initial += 1
        if nonstarters + initial > MAX_NONSTARTERS:
            raise TextNormalizationError(position)

        trailing = 0
        for item in reversed(expanded):
            if unicodedata.combining(item) == 0:
                break
            trailing += 1
        nonstarters = nonstarters + trailing if trailing == len(expanded) else trailing
