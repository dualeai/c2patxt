"""Append a signed C2PA Annex A.8 Content Credential to plain text.

The producer normalizes the visible text to NFC, then appends the wrapper. So the
exclusion offsets and the bytes the validator hashes refer to the same text.

Ed25519 signatures are deterministic, so the same text, signer, disclosure and fully
pinned :class:`EmbedContext` give the same bytes. An unset context field gets a fresh
manifest UUID, instance ID or creation time.

``embed`` takes a :class:`Disclosure`, not arbitrary assertions, so it emits only the
fields this package defines.
"""

from __future__ import annotations

import dataclasses
import datetime
import uuid
from collections.abc import Callable

from c2patxt._cose import (
    _prepare_signed_claim,  # pyright: ignore[reportPrivateUsage] -- producer-internal handoff
    _serialize_signed_claim,  # pyright: ignore[reportPrivateUsage] -- same handoff
)
from c2patxt._fixpoint import solve
from c2patxt._locate import find_wrappers
from c2patxt._normalization import normalize_nfc
from c2patxt._selectors import build_wrapper
from c2patxt.exceptions import C2paTextError
from c2patxt.manifest import (
    DEFAULT_HASH_ALGORITHM,
    HASH_ALGORITHMS,
    _prepare_manifest,  # pyright: ignore[reportPrivateUsage] -- both modules are producer internals
    _rfc3339_tdate,  # pyright: ignore[reportPrivateUsage] -- shared tdate validation
    _serialize_prepared_manifest,  # pyright: ignore[reportPrivateUsage] -- same producer boundary
    _utf8_size,  # pyright: ignore[reportPrivateUsage] -- shared CDDL tstr validation
)
from c2patxt.signing import Disclosure, Signer

# ``max-tstr-length`` in the C2PA 2.4 CDDL schemas. CDDL ``.size`` on a text
# string counts its UTF-8 bytes (RFC 8610 3.8.1), not Python code points.
_MAX_TSTR_LENGTH = 1_000_000
_UUID_VERSION = 4


class AlreadyMarkedError(C2paTextError, ValueError):
    """``embed`` was called on text that already carries a wrapper.

    Producer policy: a second wrapper could make the text ambiguous, and replacing the
    first would discard another producer's signed claim.

    Attributes:
        span: ``(utf8_start, utf8_stop)`` of the first wrapper present. These are BYTE
            offsets; use :func:`strip` to remove it, not a ``str`` slice.
    """

    def __init__(self, utf8_start: int, utf8_stop: int) -> None:
        self.span = (utf8_start, utf8_stop)
        super().__init__(
            f"text already carries a Content Credential at bytes {utf8_start}-{utf8_stop}; "
            "call strip() first if you mean to re-mark it, or leave it alone"
        )

    def __reduce__(self) -> tuple[type[AlreadyMarkedError], tuple[int, int]]:
        return (self.__class__, self.span)


def _default_when() -> datetime.datetime:
    return datetime.datetime.now(tz=datetime.timezone.utc)


@dataclasses.dataclass(frozen=True, slots=True)
class EmbedContext:
    """Manifest identity, time and hard-binding choices for :func:`embed`.

    The defaults are a fresh UUID, a fresh instance ID and the current time. Pin all
    three for reproducible output.
    """

    manifest_uuid: uuid.UUID | None = None
    """Identifies this manifest (8.1); must be a version 4 UUID. Fresh by default.
    Do not reuse one across documents."""

    instance_id: str | None = None
    """The claim's required ``instanceID``. Defaults to a fresh ``xmp:iid:`` URN.
    Supplied values must contain 1 to 1,000,000 UTF-8 bytes."""

    when: datetime.datetime | None = None
    """Claimed creation time, recorded in ``c2pa.created``. Defaults to now, UTC.
    A naive datetime, or a UTC offset that is not a whole minute, is rejected: RFC
    3339, which C2PA ``tdate`` uses, cannot write either."""

    generator_name: str = "c2patxt"
    """Value for ``claim_generator_info.name``: the software that marks the text."""

    generator_version: str | None = None
    """Optional ``claim_generator_info.version``. Unset by default: validation does not
    need it, and with it each release would emit different bytes for the same input."""

    algorithm: str = DEFAULT_HASH_ALGORITHM
    """Hash algorithm for the hard binding and the hashed assertion references: sha256,
    sha384 or sha512 (13.1). The claim signature stays Ed25519."""

    def __post_init__(self) -> None:
        if self.manifest_uuid is not None and (
            self.manifest_uuid.variant != uuid.RFC_4122 or self.manifest_uuid.version != _UUID_VERSION
        ):
            msg = "EmbedContext.manifest_uuid must be an RFC 4122 variant UUID version 4 (C2PA 8.1)"
            raise ValueError(msg)
        if self.instance_id is not None:
            instance_id_size = _utf8_size(self.instance_id, field="EmbedContext.instance_id")
            if not 1 <= instance_id_size <= _MAX_TSTR_LENGTH:
                msg = "EmbedContext.instance_id must contain 1 to 1,000,000 UTF-8 bytes (C2PA claim-map-v2)"
                raise ValueError(msg)

        generator_name_size = _utf8_size(self.generator_name, field="EmbedContext.generator_name")
        if not 1 <= generator_name_size <= _MAX_TSTR_LENGTH:
            msg = "EmbedContext.generator_name must contain 1 to 1,000,000 UTF-8 bytes (C2PA generator-info-map)"
            raise ValueError(msg)

    def resolve(self) -> tuple[uuid.UUID, str, datetime.datetime]:
        """Fill in the defaults, once, so a single embed uses consistent values."""
        manifest_uuid = self.manifest_uuid or uuid.uuid4()
        instance_id = self.instance_id if self.instance_id is not None else f"xmp:iid:{uuid.uuid4()}"
        when = self.when or _default_when()
        _rfc3339_tdate(when)
        return manifest_uuid, instance_id, when


def embed(text: str, signer: Signer, disclosure: Disclosure, *, context: EmbedContext | None = None) -> str:
    """Return ``text`` with a signed Content Credential appended.

    The visible text is returned in NFC form and the mark is appended after it as one
    contiguous run of variation selectors preceded by U+FEFF. The selectors are
    designed not to render, but rendering behavior belongs to the consuming text
    system rather than this codec.

    Args:
        text: the text to mark. Must not already carry a wrapper.
        signer: the Ed25519 key and its certificate chain.
        disclosure: what the AI-disclosure assertion states about the generating
            model. Carries no information about who ran it.
        context: pins the manifest UUID, instance ID and claimed creation time. Omit
            for normal use; supply it for reproducible output.

    Returns:
        ``unicodedata.normalize("NFC", text)`` followed by the A.8 wrapper.

    Raises:
        AlreadyMarkedError: ``text`` already carries a Content Credential.
        MarkCorruptError: ``text`` carries a wrapper candidate whose magic matches but
            whose structure is malformed. Marking on top of it would bury the damage.
        TextNormalizationError: the NFKD form of ``text`` has more than 30 nonstarters in
            a row.
        UnencodableTextError: ``text`` holds an unpaired surrogate and cannot be
            encoded as UTF-8.
        FixpointError: the bounded padding search found no exact wrapper length. A
            subclass of ``C2paTextError`` and ``RuntimeError``.
        ValueError: the algorithm is not one 13.1 permits; ``context.when`` is naive,
            has a sub-minute UTC offset, or falls outside a carried certificate's
            validity period.
    """
    if context is None:
        context = EmbedContext()
    if context.algorithm not in HASH_ALGORITHMS:
        msg = f"unsupported hash algorithm {context.algorithm!r}; C2PA 13.1 permits {sorted(HASH_ALGORITHMS)}"
        raise ValueError(msg)

    manifest_uuid, instance_id, when = context.resolve()

    # Signer checks the 14.5.1.1 profile when it is built; validity depends on `when`,
    # so it is checked here. verify() judges validity again at its own time (15.8).
    for index, certificate in enumerate(signer.certificates):
        if certificate.not_valid_before_utc <= when <= certificate.not_valid_after_utc:
            continue
        role = "signing certificate" if index == 0 else f"x5chain[{index}] carried CA"
        msg = (
            f"the {role}'s validity period "
            f"({certificate.not_valid_before_utc.isoformat()} to {certificate.not_valid_after_utc.isoformat()}) "
            f"does not contain the claimed creation time {when.isoformat()}"
        )
        raise ValueError(msg)

    # Checked before normalization, so the offsets refer to the caller's own text.
    existing = find_wrappers(text)
    if existing:
        raise AlreadyMarkedError(existing[0].span.utf8_start, existing[0].span.utf8_stop)

    normalized = normalize_nfc(text)
    encoded = normalized.encode("utf-8")
    # The mark is a suffix, so the hash covers exactly the normalized visible text, and
    # removing the exclusion then normalizing (15.12.1.3.1) gives back these bytes.
    digest = HASH_ALGORITHMS[context.algorithm](encoded).digest()
    exclusion_start = len(encoded)

    def prepare(exclusion_length: int) -> Callable[[int], str]:
        prepared = _prepare_manifest(
            disclosure=disclosure,
            digest=digest,
            exclusion_start=exclusion_start,
            exclusion_length=exclusion_length,
            instance_id=instance_id,
            when=when,
            generator_name=context.generator_name,
            generator_version=context.generator_version,
            algorithm=context.algorithm,
            pad=b"",
        )
        signed = _prepare_signed_claim(signer, prepared.claim_bytes)

        def build(pad: int) -> str:
            signature = _serialize_signed_claim(signed, pad=pad)
            return build_wrapper(
                _serialize_prepared_manifest(
                    prepared,
                    signature=signature,
                    manifest_uuid=manifest_uuid,
                )
            )

        return build

    # The exclusion names the wrapper, whose length depends on the manifest, which
    # contains the exclusion. _fixpoint resolves the loop.
    wrapper, _ = solve(prepare)
    return normalized + wrapper
