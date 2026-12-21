"""Public exception hierarchy.

How the public functions report each outcome:

- No mark: ``extract`` and ``locate`` return ``None``, ``strip`` returns the text
  unchanged, and ``verify`` returns ``UNMARKED``. Most text is unmarked, so absence
  is never an exception.
- A wrapper whose magic matches but whose header is malformed, and no valid wrapper
  beside it: ``embed``, ``extract``, ``locate`` and ``strip`` raise
  ``MarkCorruptError``; ``verify`` returns ``INVALID`` with the same status code.
- More than one valid wrapper: ``extract`` raises ``MarkCorruptError``
  (``manifest.text.multipleWrappers``); ``verify`` keeps the wrapper the signed
  exclusion names, and returns ``INVALID`` with that code when more than one matches.
- An intact wrapper whose manifest does not parse: ``extract`` raises
  ``MarkCorruptError``; ``verify`` returns ``INVALID``.
- A manifest that parses but fails validation: ``verify`` returns ``INVALID`` with
  its status codes. ``extract`` does not validate.
"""

from __future__ import annotations

from c2patxt.status import StatusCode

__all__ = [
    "C2paTextError",
    "MarkCorruptError",
    "TextNormalizationError",
    "UnencodableTextError",
]


class C2paTextError(Exception):
    """Base class for the errors this package defines.

    Private CBOR, COSE and JUMBF errors are translated into these errors, or into
    status codes, at the public boundary. Each concrete error also derives from a
    built-in category such as ``ValueError``. Invalid arguments, such as an
    ``EmbedContext`` field out of range, raise a plain ``ValueError``.
    """


class TextNormalizationError(C2paTextError, ValueError):
    """The text's NFKD form has more than 30 nonstarters in a row (UAX15-D3), so NFC is refused.

    ``position`` is a character index into the caller's string.
    """

    def __init__(self, position: int) -> None:
        self.position = position
        super().__init__(
            f"text exceeds the 30-nonstarter normalization limit at character {position} (Unicode UAX #15 D3)"
        )

    def __reduce__(self) -> tuple[type[TextNormalizationError], tuple[int]]:
        return (self.__class__, (self.position,))


class MarkCorruptError(C2paTextError, ValueError):
    """A wrapper's magic number matched, but the structure is malformed.

    Catchable as ``C2paTextError`` and as ``ValueError``.

    Carrier damage uses ``manifest.text.corruptedWrapper`` (15.12.1.3.2). A fault
    inside an intact wrapper uses the narrower claim, signature, assertion or plural
    wrapper code named by its validation clause. Unsupported algorithms remain verdict
    outcomes rather than exceptions.

    Attributes:
        msg: The failure. It can quote a value from the manifest, such as a box
            label; treat it as untrusted text.
        pos: UTF-8 byte offset where parsing stopped; ``0`` when
            ``document_length`` is ``None``.
        document_length: Total UTF-8 byte length of the text, or ``None`` for a
            failure inside the manifest, which has no useful text position. The
            exception keeps the length, not the possibly hostile text.
        code: The C2PA status code, the same vocabulary as ``Verdict.failure``.
    """

    def __init__(
        self,
        msg: str,
        pos: int,
        document_length: int | None = None,
        code: StatusCode = StatusCode.TEXT_CORRUPTED_WRAPPER,
    ) -> None:
        self.msg = msg
        self.pos = pos
        self.document_length = document_length
        # Not every structural rejection is a damaged wrapper. Two claim boxes, or a
        # claim that is not CBOR, have their own codes (15.6.1 claim.multiple, 15.6.2
        # claim.cbor.invalid); corruptedWrapper there would point at byte damage that
        # is not present.
        self.code = code
        super().__init__(msg)

    def __str__(self) -> str:
        """Format a byte location when the carrier boundary supplied one."""
        if self.document_length is None:
            return self.msg
        # A length-prefixed wrapper that runs off the end is the common corruption
        # here, and "end of text" says that more plainly than "byte 41".
        where = "end of text" if self.pos >= self.document_length else f"byte {self.pos}"
        return f"{self.msg} (at {where})"

    def __reduce__(self) -> tuple[type[MarkCorruptError], tuple[str, int, int | None, StatusCode]]:
        return (self.__class__, (self.msg, self.pos, self.document_length, self.code))


class UnencodableTextError(C2paTextError, ValueError):
    """``text`` contains a lone surrogate and cannot be encoded as UTF-8.

    Catchable as ``C2paTextError`` and as ``ValueError``.

    A Python ``str`` can hold unpaired surrogates, from ``surrogateescape`` decoding,
    ``os.fsdecode`` or unpaired JSON escapes, but UTF-8 cannot. Every offset in this
    format is a UTF-8 byte offset, so there is no verdict to give about such a string.

    Raised before the scan starts, so a caller that catches only ``C2paTextError``
    never sees a ``UnicodeEncodeError``.
    """

    def __init__(self, position: int) -> None:
        self.position = position
        super().__init__(
            f"text contains an unpaired surrogate at index {position} and cannot be encoded as UTF-8; "
            "decode the input strictly, or re-encode it with errors='replace' before marking or verifying"
        )

    def __reduce__(self) -> tuple[type[UnencodableTextError], tuple[int]]:
        return (self.__class__, (self.position,))
