"""Property-based tests. Hypothesis searches for the input we did not think of.

WHY THESE ARE NOT MORE ROUND TRIPS
-----------------------------------
``decode(encode(x)) == x`` is the weakest property a codec has: it stays true when
encode and decode share a bug. The deterministic selector suite therefore owns the
complete A.8.3.1 formula check. Properties here cover larger input spaces and failure
invariants that example tests cannot enumerate.

The end-to-end ones are budgeted deliberately: each example normalizes, builds and
signs a complete manifest, so a 100-example default would dominate the suite.
"""

from __future__ import annotations

import contextlib
import unicodedata

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from c2patxt import (
    Provenance,
    UnencodableTextError,
    embed,
    extract,
    locate,
    strip,
    verify,
)
from c2patxt._cbor import CborDecodeError, loads
from c2patxt._selectors import bytes_to_selectors
from c2patxt.constants import MARKER
from c2patxt.signing import Signer
from c2patxt.status import StatusCode
from tests._a8 import selector_bytes, selectors
from tests.conftest import DISCLOSURE, PINNED_EMBED_CONTEXT

#: Excludes surrogates, which UTF-8 cannot represent -- they have their own property
#: below. Everything else in the BMP and beyond is fair game.
TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=200)
ORDINARY_TEXT = st.text(
    alphabet=st.characters(exclude_categories=("Cs", "Mn"), exclude_characters=(MARKER,)),
    max_size=200,
)


def _is_stream_safe(text: str) -> bool:
    """UAX15-D3 stated directly over the whole NFKD form."""
    nonstarters = 0
    for character in unicodedata.normalize("NFKD", text):
        nonstarters = nonstarters + 1 if unicodedata.combining(character) else 0
        if nonstarters > 30:
            return False
    return True


STREAM_SAFE_TEXT = TEXT.filter(_is_stream_safe)


# --------------------------------------------------------------------------------
# Selector-run UTF-8 cost
# --------------------------------------------------------------------------------


@given(st.binary(max_size=256))
def test_the_utf8_cost_of_a_run_follows_from_its_bytes(payload: bytes) -> None:
    """The fact the whole padding fixpoint rests on: cost depends on CONTENT.

    Bytes 0x00-0x0F land in U+FE00's plane and cost 3 UTF-8 bytes; everything else
    lands in U+E0100's and costs 4. If this ever stops holding, _fixpoint's search is
    solving the wrong problem.
    """
    expected = sum(3 if byte < 0x10 else 4 for byte in payload)
    assert len(bytes_to_selectors(payload).encode("utf-8")) == expected


@given(st.binary(max_size=64))
def test_cbor_never_raises_anything_but_its_own_error(payload: bytes) -> None:
    """Arbitrary bytes reach this decoder from attacker-controlled text.

    A stray IndexError or struct.error escaping here means a caller who correctly
    catches CborDecodeError still crashes.
    """
    with contextlib.suppress(CborDecodeError):
        loads(payload)


# --------------------------------------------------------------------------------
# What must never happen, on arbitrary input
# --------------------------------------------------------------------------------


@given(TEXT)
def test_verify_never_raises_an_unexpected_type(text: str) -> None:
    """verify()'s documented contract, searched rather than sampled.

    This domain excludes lone surrogates, so the documented encoding exception is
    unreachable. Every generated value must therefore produce a verdict.
    """
    verdict = verify(text)
    assert verdict.state in set(Provenance)


@given(ORDINARY_TEXT)
def test_ordinary_text_is_unmarked_at_every_public_reader(text: str) -> None:
    """This domain excludes the marker and selector code points by construction."""
    assert locate(text) is None
    assert extract(text) is None
    assert verify(text).state is Provenance.UNMARKED


@given(st.text(alphabet=st.characters(min_codepoint=0xD800, max_codepoint=0xDFFF), min_size=1, max_size=4))
def test_lone_surrogates_raise_our_error_at_every_public_text_entry_point(signer: Signer, surrogates: str) -> None:
    """No public fast path may return before enforcing the shared UTF-8 wire boundary."""
    operations = (
        lambda: embed(surrogates, signer, DISCLOSURE),
        lambda: extract(surrogates),
        lambda: locate(surrogates),
        lambda: strip(surrogates),
        lambda: verify(surrogates),
    )
    for operation in operations:
        with pytest.raises(UnencodableTextError) as caught:
            operation()
        assert caught.value.position == 0


# --------------------------------------------------------------------------------
# The full pipeline. Budgeted because every example builds and signs a manifest.
# --------------------------------------------------------------------------------


@given(STREAM_SAFE_TEXT)
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_marked_text_always_verifies(signer: Signer, text: str) -> None:
    """The end-to-end property, over text nobody chose by hand."""
    assert verify(embed(text, signer, DISCLOSURE)).state is Provenance.VALID


@given(STREAM_SAFE_TEXT)
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_strip_undoes_embed_up_to_normalization(signer: Signer, text: str) -> None:
    """embed() normalizes to NFC, so the identity holds against NFC(text), not text.

    Asserted against ``unicodedata`` rather than against embed()'s own output, so a
    normalization bug in embed() cannot satisfy the property by agreeing with itself.
    """
    assert strip(embed(text, signer, DISCLOSURE)) == unicodedata.normalize("NFC", text)


@given(STREAM_SAFE_TEXT, st.integers(min_value=0, max_value=200))
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_an_insertion_into_visible_text_invalidates_the_declared_exclusion(
    signer: Signer, text: str, position: int
) -> None:
    """An insertion moves the wrapper away from the signed byte range."""
    marked = embed(text, signer, DISCLOSURE)
    visible = marked[: marked.index(MARKER)]
    wrapper = marked[marked.index(MARKER) :]

    cut = min(position, len(visible))
    tampered = visible[:cut] + "\u200b" + visible[cut:] + wrapper

    verdict = verify(tampered)
    assert verdict.state is Provenance.INVALID
    # The code, because a manifest that failed to parse is INVALID too. MALFORMED, not
    # MISMATCH: the insertion moves the wrapper off the declared exclusion, and
    # 15.12.1.3.1 step 3 rejects that before any byte is hashed. The next test reaches
    # the digest.
    assert StatusCode.DATA_HASH_MALFORMED in verdict.codes()


def test_a_canonically_equivalent_equal_width_rewrite_keeps_the_binding(signer: Signer) -> None:
    """The hard binding covers NFC-normalized text, not the stored byte sequence."""
    marked = embed("q\u0323\u0301", signer, DISCLOSURE)
    rewritten = marked.replace("q\u0323\u0301", "q\u0301\u0323", 1)

    assert rewritten.encode() != marked.encode()
    assert len(rewritten.encode()) == len(marked.encode())
    verdict = verify(rewritten)
    assert verdict.state is Provenance.VALID
    assert StatusCode.DATA_HASH_MATCH in verdict.codes()


@given(
    st.text(alphabet=st.characters(min_codepoint=0x20, max_codepoint=0x7E), min_size=1, max_size=64),
    st.integers(min_value=0, max_value=200),
)
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_a_same_length_edit_is_caught_by_the_digest_itself(signer: Signer, text: str, position: int) -> None:
    """A same-length edit leaves the wrapper in place, so only the digest can catch it.

    Printable ASCII, so a replacement keeps the byte length and embed() normalizes
    nothing.
    """
    marked = embed(text, signer, DISCLOSURE)
    visible = marked[: marked.index(MARKER)]
    wrapper = marked[marked.index(MARKER) :]

    cut = position % len(visible)
    replacement = "X" if visible[cut] != "X" else "Y"
    tampered = visible[:cut] + replacement + visible[cut + 1 :] + wrapper
    assert len(tampered.encode("utf-8")) == len(marked.encode("utf-8")), "the edit must not move the wrapper"

    verdict = verify(tampered)
    assert verdict.state is Provenance.INVALID
    assert StatusCode.DATA_HASH_MISMATCH in verdict.codes()


def _literal_a8_wrapper(payload: bytes) -> str:
    """Frame bytes from A.8 literals, independent of the package wrapper builder."""
    body = bytes.fromhex("4332504154585400") + b"\x01" + len(payload).to_bytes(4, "big") + payload
    return "\ufeff" + selectors(body)


@given(st.binary(max_size=400))
@settings(max_examples=200, deadline=None)
def test_verify_rejects_arbitrary_manifest_bytes_in_a_literal_carrier(payload: bytes) -> None:
    """Arbitrary bytes in a well-formed carrier produce INVALID, never an exception.

    The carrier is built from A.8 literals, not this package's encoder, so the payload
    reaches the JUMBF parser; deeper layers only when the bytes have their structure.
    """
    prefix = "Doc."
    text = prefix + _literal_a8_wrapper(payload)
    span = locate(text)
    assert span is not None
    assert (span.utf8_start, span.utf8_stop) == (len(prefix.encode("utf-8")), len(text.encode("utf-8")))

    verdict = verify(text)
    assert verdict.state is Provenance.INVALID
    assert verdict.failure


@given(STREAM_SAFE_TEXT)
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_removing_the_carrier_restores_the_nfc_text(signer: Signer, text: str) -> None:
    """Removing the located carrier leaves exactly the NFC form of the input.

    The expected side comes from ``unicodedata``, not from embed(). The span comes from
    ``locate()``, because U+FEFF may also occur in the caller's visible text.
    """
    marked = embed(text, signer, DISCLOSURE)

    span = locate(marked)
    assert span is not None
    encoded = marked.encode("utf-8")
    visible = (encoded[: span.utf8_start] + encoded[span.utf8_stop :]).decode("utf-8")

    assert visible == unicodedata.normalize("NFC", text)


@given(STREAM_SAFE_TEXT)
@settings(max_examples=15, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_the_full_remark_cycle_is_byte_stable(signer: Signer, text: str) -> None:
    """embed -> strip -> embed produces identical bytes over generated input.

    Ed25519 has no randomness source (RFC 8032 5.1.6 derives the nonce from the key
    and message), so any instability here is a bug in our canonicalization, not in the
    signature. The context is pinned because the manifest UUID and instance ID are
    fresh per mark otherwise.
    """
    first = embed(text, signer, DISCLOSURE, context=PINNED_EMBED_CONTEXT)
    second = embed(strip(first), signer, DISCLOSURE, context=PINNED_EMBED_CONTEXT)
    assert first == second


@given(STREAM_SAFE_TEXT)
@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
def test_the_located_span_always_decodes_back_to_the_wrapper(signer: Signer, text: str) -> None:
    """``locate()`` must return the exact wrapper range, not merely a nearby range.

    Sliced out of the caller's own bytes it must start with the U+FEFF marker,
    contain nothing but variation selectors after that, and be exactly the length the
    wrapper's own header declares. The selectors are decoded through their Unicode
    names (``tests/_a8.py``), not this package's decoder.
    """
    marked = embed(text, signer, DISCLOSURE)
    span = locate(marked)
    assert span is not None

    encoded = marked.encode("utf-8")
    assert span.utf8_stop == len(encoded), "embed() appends one wrapper, so it ends the text"
    wrapper = encoded[span.utf8_start : span.utf8_stop].decode("utf-8")

    assert wrapper.startswith(MARKER)
    body = selector_bytes(wrapper[len(MARKER) :])

    # magic(8) || version(1) || manifestLength(4, big-endian) || manifest
    assert body[:9] == b"C2PATXT\x00\x01"
    assert len(body) == 13 + int.from_bytes(body[9:13], "big")
    store = extract(marked)
    assert store is not None
    assert store.raw == body[13:]
