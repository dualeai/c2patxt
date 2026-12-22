"""Tests for :func:`c2patxt.strip`.

The non-ASCII cases are the point. An ASCII-only test suite passes just as happily
against the naive ``str``-slice this function exists to replace.
"""

from __future__ import annotations

import pytest

from c2patxt import MarkCorruptError, Provenance, UnencodableTextError, embed, locate, strip, verify
from c2patxt.constants import MARKER
from c2patxt.signing import Signer
from tests._a8 import selectors
from tests.conftest import DISCLOSURE, mark


def _wrapper_from_spec(version: int, payload: bytes) -> str:
    """A literal A.8 wrapper: U+FEFF, then magic, version, big-endian length, payload."""
    body = bytes.fromhex("4332504154585400") + bytes([version]) + len(payload).to_bytes(4, "big") + payload
    return "\ufeff" + selectors(body)


def _corrupt_wrapper_from_spec() -> str:
    """A literal A.8 wrapper header declaring unsupported version 2."""
    return _wrapper_from_spec(2, b"")


@pytest.mark.parametrize(
    "text",
    [
        "Hello world.",
        "Rapport sur l'été 漢字",
        "مرحبا שלום",
        "café",
        "emoji \U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466 zwj",
        "",
    ],
)
def test_strip_returns_the_original_text(text: str, signer: Signer) -> None:
    """Round trip. The non-ASCII cases are why this function is not a str slice."""
    assert strip(mark(text, signer)) == text


def test_the_naive_string_slice_is_wrong_and_strip_is_not(signer: Signer) -> None:
    """The exact failure strip() exists to prevent, demonstrated side by side.

    Span holds BYTE offsets. Slicing a str with them drops too few characters on
    non-ASCII text, leaving a zero-width residue of the old mark. That residue is
    invisible on screen, is shorter than the magic number so verify() calls the
    document UNMARKED rather than corrupt, and would be baked permanently inside the
    next mark's hashed text.
    """
    marked = mark("Rapport sur l'été 漢字", signer)

    span = locate(marked)
    assert span is not None
    naive = marked[: span.utf8_start] + marked[span.utf8_stop :]

    assert naive != "Rapport sur l'été 漢字"
    assert MARKER in naive, "the residue is what makes this dangerous"
    assert strip(marked) == "Rapport sur l'été 漢字"


def test_stripping_unmarked_text_changes_nothing() -> None:
    """Absence is not an error, and must not be a surprise."""
    for text in ("", "plain prose", "\u2764\ufe0f emoji selectors", "\ufeffleading BOM"):
        assert strip(text) == text


def test_strip_then_embed_is_the_supported_re_marking_path(signer: Signer) -> None:
    """The path AlreadyMarkedError's message names: strip, then embed."""
    marked = mark("The original text.", signer)
    remarked = embed(strip(marked), signer, DISCLOSURE)
    assert verify(remarked).state is Provenance.VALID
    assert remarked.count(MARKER) == 1


def test_every_wrapper_is_removed_not_only_the_first(signer: Signer) -> None:
    """A document with two wrappers is already invalid; leaving one behind would
    produce text that still fails for a reason the caller thought they had fixed."""
    first = mark("Document one.", signer)
    second = mark("Document two.", signer)
    doubled = first + second[second.index(MARKER) :]

    assert doubled.count(MARKER) == 2
    assert strip(doubled) == "Document one."


def test_strip_refuses_a_corrupt_wrapper_rather_than_guessing() -> None:
    """Removing an unknown extent is guesswork, and guessing here silently truncates
    the caller's document."""
    with pytest.raises(MarkCorruptError, match="unsupported wrapper version 2"):
        strip("Doc." + _corrupt_wrapper_from_spec())


def test_strip_removes_a_literal_wrapper_between_non_ascii_text() -> None:
    """The wrapper comes from A.8 literals, not from ``embed``, and sits mid-text."""
    assert strip("été " + _wrapper_from_spec(1, b"\x00\x10\xff") + " 漢字") == "été  漢字"


@pytest.mark.parametrize("corrupt_first", [False, True], ids=["valid-then-corrupt", "corrupt-then-valid"])
def test_strip_refuses_corruption_beside_a_valid_wrapper(signer: Signer, *, corrupt_first: bool) -> None:
    """Detection may keep the valid mark, but destructive removal cannot guess the corrupt extent."""
    valid = mark("Document.", signer)
    corrupt = _corrupt_wrapper_from_spec()
    mixed = corrupt + valid if corrupt_first else valid + corrupt

    with pytest.raises(MarkCorruptError) as caught:
        strip(mixed)

    assert caught.value.code == "manifest.text.corruptedWrapper"


def test_strip_reports_unencodable_text_like_every_other_entry_point() -> None:
    with pytest.raises(UnencodableTextError):
        strip("\ud800" + MARKER + "x")
