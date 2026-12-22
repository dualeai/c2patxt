"""Typed narrowing for decoded JSON and CBOR in tests.

``json.loads`` returns ``Any``, which this project bans, and under pyright strict an
``isinstance(x, dict)`` check on an untyped value yields ``dict[Unknown, Unknown]``.
These helpers narrow through closed types instead.
"""

from __future__ import annotations

import json
import pathlib
from typing import TypeAlias

from c2patxt._cbor import CborValue

__all__ = [
    "JsonValue",
    "as_mapping",
    "load_object",
    "str_field",
]

JsonValue: TypeAlias = "str | int | float | bool | list[JsonValue] | dict[str, JsonValue] | None"


def load_object(path: pathlib.Path) -> dict[str, JsonValue]:
    """Parse a JSON file and narrow the document to an object."""
    doc: JsonValue = json.loads(path.read_text("utf-8"))
    assert isinstance(doc, dict), f"{path.name}: expected a JSON object"
    return doc


def str_field(doc: JsonValue, *path: str) -> str:
    """Walk a nested JSON object and return the string leaf at ``path``."""
    node: JsonValue = doc
    for key in path:
        assert isinstance(node, dict), f"expected an object at {key!r}"
        node = node[key]
    assert isinstance(node, str), f"expected a string at {path[-1]!r}"
    return node


def as_mapping(value: CborValue, where: str) -> dict[str, CborValue]:
    """Narrow a decoded CBOR or JSON object to its str-keyed entries."""
    assert isinstance(value, dict), f"{where}: expected a mapping"
    return {key: item for key, item in value.items() if isinstance(key, str)}
