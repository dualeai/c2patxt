"""
Wrapper detection (C2PA 2.4 A.8.4.2, 15.5.2.5).

Scanning, and ``strip``, which removes what the scan finds: removal is "locate, then
delete that span", so it shares the span rules. No keys, no hashing, no manifest
parsing.

Offsets index the **as-stored** UTF-8 encoding of the text, not its NFC form. That is
the frame of 15.12.1.3.1: step 5 removes the wrapper bytes according to the exclusion
range, and only step 6 normalizes what remains.

A.8.7.3 says the opposite, "perform normalization before calculating offsets", and the
two differ when the stored text is not NFC: for ``"cafe" + U+0301`` and a wrapper, the
wrapper starts at byte 6 as stored but byte 5 in NFC. A.8.5 refers to the Validation
clause "for the normative procedure", so we follow 15.12.1.3.1 (docs/deviations.md,
"Hash ordering"). ``embed`` normalizes before it appends, so for its own output the
two frames are the same.
"""

from __future__ import annotations

import dataclasses
import re

from c2patxt._selectors import parse_wrapper_body, selector_to_byte
from c2patxt.constants import (
    HEADER_SIZE,
    MAGIC,
    MARKER,
    MAX_SELECTOR_RUN,
    VS_HIGH_BASE,
    VS_HIGH_MAX,
    VS_LOW_BASE,
    VS_LOW_MAX,
)
from c2patxt.exceptions import MarkCorruptError, UnencodableTextError


@dataclasses.dataclass(frozen=True, slots=True)
class Span:
    """A byte range in the as-stored UTF-8 encoding of the text.

    These are BYTE offsets, not string indices. A.8.7.3: "work with byte offsets, not
    character offsets". Slicing a ``str`` with them gives the wrong result for
    non-ASCII text: for ``"cafe" + U+0301`` and a wrapper, the wrapper begins at code
    point 5 but byte 6.

    This is also the range in the ``c2pa.hash.data`` ``exclusions``, and it INCLUDES
    the U+FEFF. A.8 does not say whether it should: A.8.2.2 leaves U+FEFF out of the
    wrapper structure, while A.8.4.1 says the wrapper is "prefixed with" it. Producer
    and validator both include it (docs/deviations.md).
    """

    utf8_start: int
    utf8_stop: int

    def __post_init__(self) -> None:
        if self.utf8_start < 0 or self.utf8_stop < self.utf8_start:
            msg = f"invalid span: [{self.utf8_start}, {self.utf8_stop})"
            raise ValueError(msg)

    def __len__(self) -> int:
        return self.utf8_stop - self.utf8_start


@dataclasses.dataclass(frozen=True, slots=True)
class WrapperMatch:
    """One located wrapper: where it sits, and the JUMBF payload it carries."""

    span: Span
    payload: bytes


#: The two A.8.3.1 blocks as a character class. The ``MAX_SELECTOR_RUN`` bound is in
#: the pattern, so a long run of selectors costs at most that many steps.
_RUN = re.compile(
    f"[\\U{VS_LOW_BASE:08X}-\\U{VS_LOW_MAX:08X}\\U{VS_HIGH_BASE:08X}-\\U{VS_HIGH_MAX:08X}]{{0,{MAX_SELECTOR_RUN}}}"
)

#: Selector code point to the Latin-1 character standing for its byte. Built FROM
#: ``selector_to_byte``, the function carrying A.8.3.2's formula, so the bulk path
#: cannot disagree with the one-character path.
_DECODE_TABLE = {
    codepoint: chr(value)
    for codepoint in (*range(VS_LOW_BASE, VS_LOW_MAX + 1), *range(VS_HIGH_BASE, VS_HIGH_MAX + 1))
    if (value := selector_to_byte(codepoint)) is not None
}


def _decode_run(text: str, start: int) -> tuple[bytes, int]:
    """Decode the contiguous selector run beginning at ``start``.

    Returns the decoded bytes, at most ``MAX_SELECTOR_RUN`` of them, and the index one
    past the part decoded. The regex and translation table keep the scan in C; Latin-1
    maps code point N back to byte N.
    """
    run = _RUN.match(text, start)
    assert run is not None  # noqa: S101 -- _RUN accepts empty at every valid start.
    return run.group().translate(_DECODE_TABLE).encode("latin-1"), run.end()


def require_encodable(text: str) -> int:
    """Return the UTF-8 length, rejecting text UTF-8 cannot represent.

    Every public function reaches this through ``_scan_wrappers`` before it scans, so
    a lone surrogate raises ``UnencodableTextError`` with its index instead of a
    ``UnicodeEncodeError`` from inside the scan.
    """
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise UnencodableTextError(exc.start) from exc


def _scan_wrappers(text: str) -> tuple[list[WrapperMatch], MarkCorruptError | None]:
    """Return the valid wrappers and the first corrupt candidate, if any.

    Detection ignores a corrupt decoy when a valid wrapper exists. ``strip`` raises on
    it, because it cannot remove a candidate whose extent is unknown.
    """
    document_length = require_encodable(text)

    matches: list[WrapperMatch] = []
    corrupt: MarkCorruptError | None = None
    marker_bytes = len(MARKER.encode("utf-8"))

    index = 0
    # Advance a running byte offset with the character index; repeatedly encoding the
    # entire prefix would make a document containing many candidates quadratic.
    prefix_bytes = 0
    consumed_index = 0

    while True:
        found = text.find(MARKER, index)
        if found < 0:
            break

        prefix_bytes += len(text[consumed_index:found].encode("utf-8"))
        consumed_index = found

        run, _ = _decode_run(text, found + len(MARKER))

        # Hazards 1 and 3: the magic does not match, or the run is too short to hold
        # one. (Hazard 2, the leading BOM, has no branch of its own by design.)
        # Neither is an error; advance past this marker and keep scanning.
        if len(run) < len(MAGIC) or run[: len(MAGIC)] != MAGIC:
            index = found + len(MARKER)
            continue

        try:
            payload = parse_wrapper_body(
                run,
                document_length=document_length,
                offset=prefix_bytes + marker_bytes,
            )
        except MarkCorruptError as exc:
            if corrupt is None:
                corrupt = exc
            index = found + len(MARKER)
            continue

        # Hazard 4: the wrapper's extent comes from the declared length, not the run.
        wrapper_chars = len(MARKER) + HEADER_SIZE + len(payload)
        wrapper_text = text[found : found + wrapper_chars]
        stop = prefix_bytes + len(wrapper_text.encode("utf-8"))

        matches.append(WrapperMatch(span=Span(prefix_bytes, stop), payload=payload))
        index = found + wrapper_chars

    return matches, corrupt


def find_wrappers(text: str) -> list[WrapperMatch]:
    """Locate every structurally valid wrapper, in order of appearance.

    Implements A.8.4.2: scan for U+FEFF; for each, decode the following contiguous
    variation-selector run; if its first eight bytes are the magic, parse the rest.

    Four cases A.8.4.2 leaves open:

    1. A candidate whose magic does not match is not an error; the scan goes on.
       Otherwise anyone who can add a selector run to a document could invalidate a
       genuine wrapper elsewhere in it.
    2. A leading byte-order mark is a U+FEFF. The magic check rejects it, with no
       special case.
    3. Fewer than eight selectors after a U+FEFF: not a wrapper, as in (1).
    4. A wrapper ends at ``HEADER_SIZE + manifestLength`` decoded bytes, not at the
       end of the run. Selectors the author wrote right after it are not part of it.

    Raises:
        MarkCorruptError: when a candidate's magic matches but its structure is
            malformed and no valid wrapper is found. A corrupt decoy cannot hide a
            genuine wrapper elsewhere in the document.
    """
    matches, corrupt = _scan_wrappers(text)
    if not matches and corrupt is not None:
        raise corrupt
    return matches


def locate(text: str) -> Span | None:
    """Return the byte span of the wrapper in ``text``, or ``None`` if unmarked.

    Offsets are byte offsets into the as-stored UTF-8 encoding; the module docstring
    says why that frame and not NFC.

    Raises:
        MarkCorruptError: a candidate's magic matched but its structure is malformed,
            and no valid wrapper is present.
        UnencodableTextError: ``text`` cannot be encoded as UTF-8.
    """
    matches = find_wrappers(text)
    if not matches:
        return None
    # Several wrappers are for verify() to judge (manifest.text.multipleWrappers);
    # locate() returns the first.
    return matches[0].span


def strip(text: str) -> str:
    """Return ``text`` with every Content Credential removed.

    :class:`Span` holds UTF-8 byte offsets, so removal splices the encoded bytes, not
    the ``str``.

    Unmarked text is returned unchanged. Every wrapper is removed, not only the first:
    leaving one would give text the caller thinks is clean.

    Raises:
        MarkCorruptError: a wrapper's magic matched but its structure is malformed.
            Removing an unknown extent would be guesswork.
        UnencodableTextError: ``text`` cannot be encoded as UTF-8.
    """
    matches, corrupt = _scan_wrappers(text)
    if corrupt is not None:
        raise corrupt
    if not matches:
        return text

    encoded = text.encode("utf-8")
    kept: list[bytes] = []
    cursor = 0
    for match in matches:
        kept.append(encoded[cursor : match.span.utf8_start])
        cursor = match.span.utf8_stop
    kept.append(encoded[cursor:])
    return b"".join(kept).decode("utf-8")
