"""
``extract``: parse the manifest store out of marked text.

This parses; it does not verify. An extracted manifest is attacker-controlled data.
The split lets a caller inspect a manifest that failed verification, for example to
see which certificate signed it, without going around the package.

Absence is never an exception: most text is unmarked, and a function that raises on
the common case gets wrapped in a bare ``except`` that also hides real corruption.
"""

from __future__ import annotations

import json
from collections.abc import Callable

from c2patxt import _cbor, _jumbf
from c2patxt._jumbf import JumbfBox, JumbfError, parse_superbox
from c2patxt._locate import find_wrappers
from c2patxt.exceptions import MarkCorruptError
from c2patxt.manifest import (
    ASSERTION_REPOSITORY_RECEIPT,
    LABEL_ASSERTION_STORE,
    LABEL_CLAIM,
    LABEL_CLAIM_SIGNATURE,
    LABEL_MANIFEST_STORE,
    UUID_ASSERTION_STORE,
    UUID_CLAIM,
    UUID_CLAIM_SIGNATURE,
    UUID_MANIFEST,
    UUID_MANIFEST_STORE,
    ManifestStore,
)
from c2patxt.status import StatusCode

_SUPERBOX_HEADER = 8
_UUID_LEGACY_MANIFEST = _jumbf.content_type_uuid(b"c2md")
_UUID_COMPRESSED_MANIFEST = _jumbf.content_type_uuid(b"c2cm")
_UUID_UPDATE_MANIFEST = _jumbf.content_type_uuid(b"c2um")
_STANDARD_MANIFEST_UUIDS = frozenset((UUID_MANIFEST, _UUID_LEGACY_MANIFEST))
_C2PA_MANIFEST_UUIDS = frozenset((*_STANDARD_MANIFEST_UUIDS, _UUID_COMPRESSED_MANIFEST, _UUID_UPDATE_MANIFEST))
_MANIFEST_PART_UUIDS = {
    LABEL_ASSERTION_STORE: UUID_ASSERTION_STORE,
    LABEL_CLAIM: UUID_CLAIM,
    LABEL_CLAIM_SIGNATURE: UUID_CLAIM_SIGNATURE,
}


def _reparse(payload: bytes) -> tuple[JumbfBox, int]:
    """Put a box header back on a nested superbox payload so it can be parsed.

    ``_jumbf`` keeps nested superboxes opaque. The length comes from the payload, not
    from the parent.
    """
    header = (_SUPERBOX_HEADER + len(payload)).to_bytes(4, "big") + _jumbf.TBOX_SUPERBOX
    return parse_superbox(header + payload)


def _require_c2pa_description(box: JumbfBox, what: str) -> str:
    """Return the label after requiring both C2PA description toggles."""
    label = box.description.label
    if label is not None and box.description.requestable:
        return label
    msg = f"{what} must set both the JUMBF Label Present and Requestable toggles"
    raise MarkCorruptError(msg, 0, code=StatusCode.GENERAL_ERROR)


def _children(
    box: JumbfBox,
    what: str,
    recognizes: Callable[[JumbfBox], bool] | None = None,
) -> dict[str, JumbfBox]:
    """Parse recognized nested superboxes, keyed by label.

    C2PA 11.1.2 requires a consumer to skip the contents of an unrecognized JUMBF
    type. Recognition therefore happens before duplicate-label handling: an unknown
    future box cannot shadow a known structural box merely by copying its label.
    """
    return {label: child for label, (child, _) in _children_with_bytes(box, what, recognizes=recognizes).items()}


def _children_with_bytes(
    box: JumbfBox,
    what: str,
    *,
    recognizes: Callable[[JumbfBox], bool] | None = None,
) -> dict[str, tuple[JumbfBox, bytes]]:
    """As :func:`_children`, but keeping each child's raw bytes.

    The bytes are the nested superbox payload, without its own LBox and TBox: what
    C2PA 8.4.2.3 hashes. They are kept from the parse, not re-serialized: hashing our
    own encoding instead of the bytes that arrived would let an attacker who can make
    the two differ substitute an assertion.

    A duplicate label is rejected, not overwritten, so a later box cannot replace the
    bytes a signed link names.
    """
    out: dict[str, tuple[JumbfBox, bytes]] = {}
    for tbox, payload in box.content:
        if tbox != _jumbf.TBOX_SUPERBOX:
            continue
        child, _ = _reparse(payload)
        label = _require_c2pa_description(child, f"a child of {what}")
        if recognizes is not None and not recognizes(child):
            continue
        if label in out:
            msg = f"{what} contains more than one box labelled {label!r}"
            if label == LABEL_CLAIM:
                code = StatusCode.CLAIM_MULTIPLE
            elif what == "the assertion store":
                # 8.4.1: a label shared by several child boxes leaves the reference
                # unresolved. It is not a second claim, so not claim.multiple.
                code = StatusCode.ASSERTION_MISSING
            else:
                code = StatusCode.GENERAL_ERROR
            raise MarkCorruptError(msg, 0, code=code)
        out[label] = (child, payload)
    return out


def _is_standard_manifest(box: JumbfBox) -> bool:
    """Recognize the current and legacy Standard Manifest UUIDs from 11.2.2."""
    return box.description.uuid in _STANDARD_MANIFEST_UUIDS


def _is_c2pa_manifest(box: JumbfBox) -> bool:
    """Recognize every C2PA Manifest type that participates in active selection."""
    return box.description.uuid in _C2PA_MANIFEST_UUIDS


def _is_manifest_part(box: JumbfBox) -> bool:
    """Recognize a structural manifest child by both its label and type UUID."""
    label = box.description.label
    return label is not None and _MANIFEST_PART_UUIDS.get(label) == box.description.uuid


def _active_manifest(store: JumbfBox) -> JumbfBox:
    """Select the last C2PA Manifest, then require a manifest type we implement."""
    manifest: JumbfBox | None = None
    for tbox, payload in store.content:
        if tbox != _jumbf.TBOX_SUPERBOX:
            continue
        child, _ = _reparse(payload)
        if not _is_c2pa_manifest(child):
            continue
        _require_c2pa_description(child, "a C2PA Manifest")
        manifest = child
    if manifest is None:
        msg = "manifest store contains no manifest"
        raise MarkCorruptError(msg, 0)

    # 15.5.1 selects the last C2PA Manifest before its type-specific validation.
    if not _is_standard_manifest(manifest):
        kind = manifest.description.uuid[:4].decode("ascii")
        msg = f"active C2PA Manifest type {kind} is not supported"
        raise MarkCorruptError(msg, 0, code=StatusCode.GENERAL_ERROR)
    return manifest


def _base_label(label: str) -> str:
    """Strip C2PA 6.4's ``__N`` instance suffix, if the label carries one.

    6.4: "Multiple assertions of the same type can occur in the same manifest... by
    adding a double-underscore and a monotonically increasing index to the label." So
    ``c2pa.metadata__1`` is a second metadata assertion, not a different type -- and a
    check written against the bare label misses every instance but the first.

    The suffix must be a double underscore followed by DIGITS. ``c2pa.metadata__x`` and
    ``c2pa.metadata_1`` are different assertions, and treating them as instances would
    accept manifests that are not conforming.
    """
    base, separator, index = label.rpartition("__")
    return base if separator and index.isdigit() else label


def _reject_json_constant(value: str) -> object:
    """Reject the non-finite number names accepted by Python but forbidden by JSON."""
    msg = f"{value} is not an RFC 8259 JSON number"
    raise ValueError(msg)


def _json_ld_assertion(box: JumbfBox, label: str) -> _cbor.CborValue | None:
    """Decode a metadata or repository-receipt assertion, which is JSON-LD.

    Returns ``None`` for any other label. C2PA 18.17.2 requires each metadata
    assertion to hold a single JSON content box, and Table 7 (18.4) also lists
    ``c2pa.repository-receipt`` as JSON-LD. Labels match with 6.4's ``__N`` suffix.
    Other JSON assertions are left undecoded.

    Raises:
        MarkCorruptError: ``assertion.json.invalid`` (15.10.3.1) when the box is not
            one ``json`` content box or the JSON is not well-formed. Any JSON value
            is accepted, not only an object: RFC 8259 calls each a JSON text.
    """
    base = _base_label(label)
    if not base.endswith(".metadata") and base != ASSERTION_REPOSITORY_RECEIPT:
        return None
    if len(box.content) != 1 or box.content[0][0] != b"json":
        msg = f"assertion {label!r} must contain exactly one JSON content box"
        raise MarkCorruptError(msg, 0, code=StatusCode.ASSERTION_JSON_INVALID)
    payload = box.content[0][1]
    try:
        # Without object hooks json.loads returns only values CborValue admits, so
        # the result needs no second walk to narrow its type.
        return json.loads(payload, parse_constant=_reject_json_constant)  # pyright: ignore[reportAny]
    except (RecursionError, ValueError) as exc:
        # 15.10.3.1: "not well-formed CBOR or is non-conforming JSON ...
        # assertion.cbor.invalid or assertion.json.invalid".
        msg = f"assertion {label!r} is not well-formed JSON"
        raise MarkCorruptError(msg, 0, code=StatusCode.ASSERTION_JSON_INVALID) from exc


def _content(
    box: JumbfBox,
    tbox: bytes,
    *,
    duplicate_code: StatusCode = StatusCode.GENERAL_ERROR,
) -> bytes | None:
    """The single content box of type ``tbox``, or None if the box carries none.

    A duplicate is rejected rather than resolved first-wins because two content boxes
    of the same type leave no defined authenticated value.

    Raises:
        MarkCorruptError: the box carries more than one content box of that type,
            reported with the caller's format-specific code. C2PA 15.6.1 reserves
            ``claim.multiple`` for multiple recognized claim boxes, not content boxes.
    """
    found: bytes | None = None
    for kind, payload in box.content:
        if kind != tbox:
            continue
        if found is not None:
            label = box.description.label
            msg = f"assertion {label!r} carries more than one {tbox.decode('ascii')} content box"
            raise MarkCorruptError(msg, 0, code=duplicate_code)
        found = payload
    return found


def _parse_assertions(assertion_store: JumbfBox | None) -> tuple[dict[str, _cbor.CborValue], dict[str, bytes]]:
    """Decode every assertion, returning the decoded values and the raw box bytes.

    The raw bytes are what 8.4.2.3 hashes (see :func:`_children_with_bytes`). With no
    assertion store, both maps are empty and the claim's links fail at validation.

    An assertion with neither a ``cbor`` nor a ``json`` box, such as an embedded-file
    ``bfdb``/``bidb`` assertion, keeps its raw bytes and has no decoded value. 11.1.4
    permits any JUMBF content type in an assertion, and in 2.4 a claim generator's
    icon lives in one, which 15.10.3.3 must still reach.

    Raises:
        MarkCorruptError: an assertion's ``cbor`` box is not well-formed CBOR, or it
            has two (``assertion.cbor.invalid``, 15.10.3.1); a JSON-LD assertion
            fails :func:`_json_ld_assertion` (``assertion.json.invalid``); or the store
            holds two boxes under one label (``assertion.missing``, 8.4.1).
    """
    assertions: dict[str, _cbor.CborValue] = {}
    assertion_bytes: dict[str, bytes] = {}
    if assertion_store is None:
        return assertions, assertion_bytes

    for label, (box, raw_box) in _children_with_bytes(assertion_store, "the assertion store").items():
        assertion_bytes[label] = raw_box

        # JSON-LD first: 18.17.2 says a metadata assertion "shall contain a single JSON
        # content type box", so it must not also be read as CBOR.
        metadata = _json_ld_assertion(box, label)
        if metadata is not None:
            assertions[label] = metadata
            continue

        payload = _content(box, b"cbor", duplicate_code=StatusCode.ASSERTION_CBOR_INVALID)
        if payload is None:
            # 11.1.4: "any Content Type defined in JUMBF ... is permitted".
            continue
        try:
            # 18.1 binds what a claim generator emits. The validator rule, 15.10.3.1,
            # rejects only CBOR that is not well-formed (RFC 8949 Appendix C), so a
            # non-deterministic encoding is accepted; the hash covers its raw bytes.
            # Duplicate map keys are still rejected: RFC 8949 calls them invalid.
            assertions[label] = _cbor.loads(payload, deterministic=False)
        except _cbor.CborDecodeError as exc:
            # 15.10.3.1: "If the content of a standard assertion is not well-formed
            # CBOR or is non-conforming JSON, the claim shall be rejected with a
            # failure code of assertion.cbor.invalid or assertion.json.invalid."
            # The handler in parse_manifest_store catches only JumbfError, so an
            # uncaught CborDecodeError would escape verify().
            msg = f"assertion {label!r} is not valid CBOR: {exc}"
            raise MarkCorruptError(msg, 0, code=StatusCode.ASSERTION_CBOR_INVALID) from exc
    return assertions, assertion_bytes


def parse_manifest_store(raw: bytes) -> ManifestStore:
    """Parse serialized JUMBF into a :class:`ManifestStore`.

    Raises:
        MarkCorruptError: the structure is not a well-formed C2PA manifest store. JUMBF
            and CBOR errors are translated into it, with the matching status code.
    """
    try:
        store, end = parse_superbox(raw)
        if end != len(raw):
            msg = f"the C2PA Manifest Store ends at byte {end}, before its {len(raw)}-byte payload"
            raise MarkCorruptError(msg, 0)
        if store.description.uuid != UUID_MANIFEST_STORE or store.description.label != LABEL_MANIFEST_STORE:
            msg = "the outer superbox is not a recognized C2PA manifest store"
            raise MarkCorruptError(msg, 0)
        _require_c2pa_description(store, "the C2PA Manifest Store")

        # 15.5.1: "The last C2PA Manifest superbox in the C2PA Manifest Store
        # superbox shall be considered the active manifest." An order rule, so the
        # store is not first collapsed into a label-keyed map.
        manifest = _active_manifest(store)
        label = _require_c2pa_description(manifest, "the active C2PA Manifest")
        parts = _children(manifest, f"manifest {label}", _is_manifest_part)

        # 15.11.3.3: "Locate the claim ... If unable to, reject claim with a
        # claim.missing failure code." Both branches below are "unable to locate": no
        # claim box, and a claim box with no cbor content.
        claim_box = parts.get(LABEL_CLAIM)
        if claim_box is None:
            msg = f"manifest carries no {LABEL_CLAIM} box"
            raise MarkCorruptError(msg, 0, code=StatusCode.CLAIM_MISSING)
        claim_bytes = _content(claim_box, b"cbor", duplicate_code=StatusCode.CLAIM_MALFORMED)
        if claim_bytes is None:
            msg = "claim box carries no cbor content box"
            raise MarkCorruptError(msg, 0, code=StatusCode.CLAIM_MISSING)

        signature_box = parts.get(LABEL_CLAIM_SIGNATURE)
        signature = _content(signature_box, b"cbor") if signature_box is not None else None
        if signature is None:
            # 15.7: claimSignature.missing. The wrapper itself is intact.
            msg = f"manifest carries no {LABEL_CLAIM_SIGNATURE} box"
            raise MarkCorruptError(msg, 0, code=StatusCode.CLAIM_SIGNATURE_MISSING)

        try:
            # 10.1 binds the generator; 15.6.2 rejects only a claim that is not
            # well-formed CBOR. The signature covers the received bytes, so any
            # well-formed encoding is accepted. Duplicate map keys are still rejected.
            claim = _cbor.loads(claim_bytes, deterministic=False)
        except _cbor.CborDecodeError as exc:
            # 15.6.2: "If the content of the claim is not well-formed CBOR, the claim
            # shall be rejected with a failure code of claim.cbor.invalid." The handler
            # below catches only JumbfError.
            msg = f"the claim is not valid CBOR: {exc}"
            raise MarkCorruptError(msg, 0, code=StatusCode.CLAIM_CBOR_INVALID) from exc
        if not isinstance(claim, dict):
            # 15.6.2: claim.cbor.invalid is for bytes that are not well-formed CBOR,
            # claim.malformed for a claim that decodes to the wrong shape.
            msg = "claim is not a CBOR map"
            raise MarkCorruptError(msg, 0, code=StatusCode.CLAIM_MALFORMED)

        assertion_store = parts.get(LABEL_ASSERTION_STORE)
        assertions, assertion_bytes = _parse_assertions(assertion_store)

    except JumbfError as exc:
        # The JUMBF byte offset stays in the message.
        raise MarkCorruptError(f"malformed manifest store: {exc}", 0) from exc

    return ManifestStore(
        manifest_label=label,
        claim={key: value for key, value in claim.items() if isinstance(key, str)},
        claim_bytes=claim_bytes,
        assertions=assertions,
        assertion_bytes=assertion_bytes,
        signature=signature,
        raw=raw,
    )


def extract(text: str) -> ManifestStore | None:
    """Return the embedded manifest store, or ``None`` if ``text`` carries no mark.

    Performs NO cryptographic validation. The returned manifest is untrusted input;
    call :func:`verify` before relying on anything in it.

    Raises:
        MarkCorruptError: a wrapper's magic matched but the wrapper or its manifest is
            malformed, or the text carries more than one wrapper
            (``manifest.text.multipleWrappers``).
        UnencodableTextError: ``text`` cannot be encoded as UTF-8.

    Several wrappers are refused because choosing among them needs 15.12.1.3.1's
    exclusion match, which is binding validation. :func:`verify` does that;
    :func:`locate` gives the spans without choosing.
    """
    matches = find_wrappers(text)
    if not matches:
        return None
    if len(matches) > 1:
        msg = f"text carries {len(matches)} wrappers; exactly one is required"
        raise MarkCorruptError(msg, 0, code=StatusCode.TEXT_MULTIPLE_WRAPPERS)
    return parse_manifest_store(matches[0].payload)
