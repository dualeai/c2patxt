"""
Wire-format constants and resource limits for C2PA 2.4 Annex A.8.

Every value here is fixed by the specification or by a stated threat model. Nothing
in this module is tunable at runtime: a limit an attacker can raise is not a limit.

Verified against C2PA Technical Specification 2.4 (2026-04-01), HTML build c7e55d5a.
"""

from __future__ import annotations

from typing import Final

__all__ = [
    "HEADER_SIZE",
    "MAGIC",
    "MARKER",
    "MAX_CBOR_DEPTH",
    "MAX_MANIFEST_LENGTH",
    "MAX_NONSTARTERS",
    "MAX_SELECTOR_RUN",
    "VERSION",
    "VS_HIGH_BASE",
    "VS_HIGH_MAX",
    "VS_LOW_BASE",
    "VS_LOW_MAX",
]

# =============================================================================
# Wire format (A.8.2.2, A.8.3.1, A.8.4.1)
# =============================================================================

MAGIC: Final = b"C2PATXT\x00"
"""Wrapper magic number, 0x4332504154585400, ASCII ``C2PATXT\\0`` (A.8.2.2)."""

VERSION: Final = 1
"""Wrapper version (A.8.2.2 fixes ``version = 1``).

Not the C2PA specification version. Any other value is rejected with
``manifest.text.corruptedWrapper``: A.8 defines no other version.
"""

HEADER_SIZE: Final = 13
"""Bytes before the JUMBF payload: magic(8) + version(1) + manifestLength(4).

A wrapper is exactly ``HEADER_SIZE + manifestLength`` decoded bytes long, however
long the selector run that holds it.
"""

MARKER: Final = "\ufeff"
"""U+FEFF, the mandatory single-character prefix (A.8.4.1).

Spelled as an escape: an invisible character in source cannot be reviewed. A
leading byte-order mark is also U+FEFF; the magic check rejects it like any other
candidate.
"""

# manifestLength is an unsigned 32-bit integer. A.8.2.2 gives no byte order; we read
# it big-endian, like the JUMBF box headers (docs/deviations.md, "Endianness").
LENGTH_STRUCT_FORMAT: Final = ">I"

# =============================================================================
# Byte-to-selector mapping (A.8.3.1, A.8.3.2)
# =============================================================================

VS_LOW_BASE: Final = 0xFE00
"""Bytes 0x00-0x0F map to U+FE00 + b (Variation Selectors block)."""

VS_LOW_MAX: Final = 0xFE0F
"""Last code point of the low block. Encodes to 3 UTF-8 bytes."""

VS_HIGH_BASE: Final = 0xE0100
"""Bytes 0x10-0xFF map to U+E0100 + (b - 16) (Variation Selectors Supplement)."""

VS_HIGH_MAX: Final = 0xE01EF
"""Last code point of the high block. Encodes to 4 UTF-8 bytes."""

# =============================================================================
# DoS protection limits
# =============================================================================
#
# This package parses untrusted text and an untrusted length-prefixed structure, and
# may run on a public verification endpoint. A.8 sets no resource limits, so the
# bounds below are ours.
#
# There is no maximum input length. A body-size cap belongs to the service that
# accepts the request; the caller has already put the string in memory.

MAX_MANIFEST_LENGTH: Final = 1 << 21
"""Largest ``manifestLength`` accepted on read or emitted, 2 MiB.

Package policy, not a C2PA limit. The reader checks it before it accepts a declared
payload.
"""

MAX_SELECTOR_RUN: Final = MAX_MANIFEST_LENGTH + HEADER_SIZE
"""Maximum selector code points decoded after one U+FEFF.

The locator decodes at most this many from a longer run, whatever ``manifestLength``
declares.
"""

MAX_CBOR_DEPTH: Final = 32
"""Maximum CBOR nesting depth, for both encoder and decoder.

Without it a short byte string can drive deep recursion through nested arrays, maps
or tags. JUMBF needs no such bound: its codec parses one level at a time and does
not recurse.
"""

MAX_NONSTARTERS: Final = 30
"""Largest NFKD nonstarter sequence accepted for NFC normalization.

UAX15-D3 sets this as the Stream-Safe Text Format boundary. C2PA requires NFC but
sets no limit, so this is package policy.
"""
