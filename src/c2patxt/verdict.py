"""
The result model: :class:`Provenance` and :class:`Verdict`.

Four states, not a boolean. Our own credential is self-signed, so a correct mark
yields ``signingCredential.untrusted``. C2PA 14.3.5 defines a *Valid* manifest without
requiring ``signingCredential.trusted``; 14.3.6 adds it for *Trusted*. "The signature
verifies but the signer is not corroborated" is therefore an outcome, not a failure.
As a boolean, every verification of our own output would read as forged.

Absence is a state of its own, not a separate ``marked`` flag: an integrator would
forget the flag and render unmarked text as "fake".

There is no fifth state for "could not check". Verification makes no network call and
reads no ambient configuration. With ``VerifyContext.now`` set and a deterministic
evaluator, it is a pure function of ``(text, context)``; otherwise it reads the clock,
and a caller's evaluator may keep its own state.
"""

from __future__ import annotations

import dataclasses
import enum
from collections.abc import Iterable

from c2patxt._locate import Span
from c2patxt.manifest import ManifestStore
from c2patxt.status import Status, StatusCode, StatusKind

__all__ = [
    "Provenance",
    "Verdict",
]


class Provenance(str, enum.Enum):
    """How much assurance a piece of text carries.

    Ordered by increasing assurance for :meth:`Verdict.at_least`, with ``UNMARKED``
    and ``INVALID`` both below ``VALID``. They are not ranked against each other:
    one is an absence of evidence, the other is evidence of a problem.
    """

    UNMARKED = "unmarked"
    """No Content Credential is present.

    This is NOT a negative finding about the text. It is the absence of a finding.
    Most text is unmarked, and absence of a mark proves nothing about origin. Never
    render this as "fake", "altered" or "failed".
    """

    INVALID = "invalid"
    """A Content Credential is present and failed validation.

    ``codes()`` says which check failed. The families below tell a reader what to
    expect; do not match on them.

    THE CARRIER
        The wrapper is damaged, or more than one located wrapper matches the signed
        exclusions.

    THE MANIFEST STRUCTURE
        The claim will not parse or is duplicated; it links an assertion that is
        absent, outside this manifest, or does not match its hash; or the store holds
        an assertion the claim does not link.

    WHAT THE ASSERTIONS ASSERT
        An actions, cloud-data, external-reference or time-stamp assertion breaks its
        15.10.3.2 rule, or the manifest carries an assertion that the specification
        requires validating and this package cannot, such as an ingredient
        (``general.error``).

    THE BINDING
        The hard binding is missing or unusable, does not match the text, names no
        located wrapper, or there is more than one binding to choose between.

    THE SIGNATURE AND THE CREDENTIAL
        The claim signature is missing or does not verify, a carried certificate is
        outside its validity window, or the certificate chain fails the 14.5.1.1
        profile.

        Validation accepts C2PA 13.2.1's ES256/384/512, PS256/384/512 and Ed25519; an
        algorithm outside that set reports ``algorithm.unsupported``. An allowed
        algorithm with a key of the wrong type reports ``claimSignature.mismatch``, not
        ``signingCredential.invalid``.

    SO INVALID DOES NOT MEAN "TAMPERED". "The text may have been altered after signing"
    is true of the binding case and false of an expired certificate, where nothing was
    altered and the mark is no longer acceptable.
    """

    VALID = "valid"
    """Well-formed, the hard binding matches, the claim signature verifies, and every
    carried certificate is inside its validity window (C2PA 14.3.5).

    The signer is NOT corroborated against any trust anchor supplied to this call.
    **This is the expected outcome for a self-signed credential and is not an
    error.** This package bundles no trust anchors, so with none supplied there is
    nothing to chain to and this is as far as verification can go.
    """

    TRUSTED = "trusted"
    """VALID, and the certificate chain reaches a supplied trust anchor.

    Requires ``VerifyContext.anchors_pem`` and a ``TrustEvaluator`` that accepts the
    chain; see :mod:`c2patxt.trust`.
    """

    def __str__(self) -> str:
        """Return the bare wire string on every supported interpreter.

        A plain ``(str, Enum)`` renders as ``Provenance.VALID`` in an f-string on
        3.11+ but as ``valid`` on 3.10, and this value is one an integrator will
        interpolate into their own API response.
        """
        return self.value

    __format__ = str.__format__


#: Assurance ordering for at_least(). UNMARKED and INVALID share the floor when
#: compared with the two assurance thresholds; neither ranks against the other.
_RANK: dict[Provenance, int] = {
    Provenance.UNMARKED: 0,
    Provenance.INVALID: 0,
    Provenance.VALID: 1,
    Provenance.TRUSTED: 2,
}


@dataclasses.dataclass(frozen=True, slots=True)
class Verdict:
    """The result of :func:`verify`.

    NOT boolean-convertible; see :meth:`__bool__`. There is no ``.ok``, ``.valid`` or
    ``.is_valid`` either: integrators would reach for any single boolean accessor, and
    it would collapse the four states into two.

    You can construct one, for example as a stub in your own tests. **A Verdict means
    something only when** :func:`verify` **returned it**; one you built yourself
    asserts nothing about any text. The builder methods are private, so no public
    method adds codes to an existing verdict.
    """

    state: Provenance
    success: tuple[Status, ...] = ()
    informational: tuple[Status, ...] = ()
    """Statuses that report a condition without invalidating the manifest.

    A data-hash assertion with extra exclusion ranges adds
    ``assertion.dataHash.additionalExclusionsPresent`` here while its digest can still
    match and the verdict can remain Valid.
    """

    failure: tuple[Status, ...] = ()
    manifest: ManifestStore | None = None
    """The parsed manifest, present whenever one manifest parsed and was selected,
    including when validation then failed, so a caller can inspect what was rejected.

    ``None`` for unmarked text, a corrupt wrapper, or several wrappers whose signed
    exclusions do not select one. Check for ``None``: hostile input is where
    ``verdict.manifest.assertions`` would raise ``AttributeError``."""

    span: Span | None = None
    """UTF-8 byte range of the wrapper in the text as stored: the selected wrapper, or
    the first one located when none could be selected.

    ``None`` for unmarked text, and when no wrapper candidate has an intact header. A
    wrapper with an intact header and a manifest that does not parse has a span."""

    def __bool__(self) -> bool:
        """Always raises. A verdict is not a boolean.

        ``UNMARKED``, ``INVALID``, ``VALID``, and ``TRUSTED`` have no safe truth-value
        mapping. Callers must branch on ``state`` or use ``at_least`` explicitly.
        """
        msg = (
            f"Verdict is not a boolean (state={self.state}). Unmarked text is not "
            "invalid text, and valid-but-untrusted is not invalid. Branch on "
            "`.state`, or call `.at_least(Provenance.VALID)`."
        )
        raise TypeError(msg)

    def at_least(self, minimum: Provenance) -> bool:
        """True if this verdict reaches ``minimum`` assurance.

        ``VALID`` and ``TRUSTED`` are assurance thresholds. ``UNMARKED`` describes
        absence and ``INVALID`` describes a failed mark, so neither is accepted as a
        threshold or ranked against the other.

        Raises:
            ValueError: ``minimum`` is not ``VALID`` or ``TRUSTED``.
        """
        if minimum not in (Provenance.VALID, Provenance.TRUSTED):
            msg = "minimum must be Provenance.VALID or Provenance.TRUSTED"
            raise ValueError(msg)
        return _RANK[self.state] >= _RANK[minimum]

    def raise_for_state(self, minimum: Provenance = Provenance.VALID) -> None:
        """Raise unless the verdict reaches ``minimum``.

        Defaults to ``VALID``: with ``TRUSTED`` as the default, a correct mark made
        with a self-signed certificate would raise.

        Raises:
            ValueError: the verdict is below ``minimum``, naming its failure codes, or
                ``minimum`` is not ``VALID`` or ``TRUSTED``.
        """
        if not self.at_least(minimum):
            codes = ", ".join(str(status.code) for status in self.failure) or "no failure codes"
            msg = f"provenance is {self.state}, required at least {minimum} ({codes})"
            raise ValueError(msg)

    def _add(self, code: StatusCode, explanation: str | None = None, *, url: str | None = None) -> Verdict:
        """Return a copy with ``code`` filed into its specification bucket.

        Private so that no caller can assemble a verdict that verification never
        produced.
        """
        return self._add_many((Status(code, url=url, explanation=explanation),))

    def _add_many(self, statuses: Iterable[Status]) -> Verdict:
        """File several statuses with one immutable result copy.

        Verification reports one success for every authenticated claim link. A new
        tuple per link would copy the whole prefix each time, so the verifier files
        them in one call.
        """
        success = list(self.success)
        informational = list(self.informational)
        failure = list(self.failure)
        changed = False
        for status in statuses:
            changed = True
            if status.kind is StatusKind.SUCCESS:
                success.append(status)
            elif status.kind is StatusKind.INFORMATIONAL:
                informational.append(status)
            else:
                failure.append(status)
        if not changed:
            return self
        return dataclasses.replace(
            self,
            success=tuple(success),
            informational=tuple(informational),
            failure=tuple(failure),
        )

    def codes(self) -> tuple[StatusCode, ...]:
        """Every status code: success, then informational, then failure."""
        return tuple(status.code for group in (self.success, self.informational, self.failure) for status in group)
