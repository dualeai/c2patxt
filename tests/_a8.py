"""Variation-selector runs from the Unicode Character Database, not from the package.

A.8.3.1 maps byte N to VARIATION SELECTOR-(N+1), and A.8.3.2 maps it back. Tests that
need the bytes of a run, or a run for given bytes, go through these names, so a wrong
base or offset in ``c2patxt.constants`` cannot also hide in the expected value.
"""

from __future__ import annotations

import unicodedata

__all__ = ["selector_bytes", "selectors"]

_PREFIX = "VARIATION SELECTOR-"


def selectors(data: bytes) -> str:
    """The run that carries ``data``."""
    return "".join(unicodedata.lookup(f"{_PREFIX}{value + 1}") for value in data)


def selector_bytes(run: str) -> bytes:
    """The bytes a run carries. A character that is not a variation selector fails."""
    data = bytearray()
    for char in run:
        name = unicodedata.name(char, "")
        assert name.startswith(_PREFIX), f"U+{ord(char):04X} is not a variation selector"
        data.append(int(name.removeprefix(_PREFIX)) - 1)
    return bytes(data)
