"""Public codec operations stay silent under the caller's logging setup."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.conftest import build_certificate


def test_public_codec_work_emits_no_log_records(caplog: pytest.LogCaptureFixture) -> None:
    """Embed and verify emit no log records, as the package docstring states.

    A logged hash comparison, wrapper offset or certificate subject would leak detail
    into a process the caller does not control. Covers embed, and verification of
    valid, invalid and unmarked text. Captured at the root logger, so a record under
    any logger name fails the test.
    """
    import c2patxt

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    signer = c2patxt.Signer(private_key=key, certificates=(build_certificate(key),))
    disclosure = c2patxt.Disclosure(media_type="text/plain", model_type=c2patxt.ModelType.GENERIC)

    with caplog.at_level("DEBUG"):
        marked = c2patxt.embed("Hello world.", signer, disclosure)
        c2patxt.verify(marked)
        c2patxt.verify(marked.replace("Hello", "Hellp", 1))
        c2patxt.verify("no mark here")

    assert caplog.records == []
