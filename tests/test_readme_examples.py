"""The code in README.md, executed, and the figures it states, measured.

This tests CODE that happens to live in a markdown file, and the few README figures
that describe what that code produces: the status lists of the quickstart mark and the
size of a mark. It does not grade prose; links are checked in ``test_doc_references.py``.

`pyproject.toml` sets `readme = "README.md"`, so that file is the entire PyPI long
description and its quickstart is the first code most readers run. The two failures
this first caught were a quickstart that called a function defined fifty lines below
it, and a worked example quoting dates already in the past.
"""

from __future__ import annotations

import contextlib
import datetime
import io
import pathlib
import re

from cryptography import x509

from c2patxt import Disclosure, Provenance, Signer, StatusCode, Verdict, VerifyContext, embed, strip, verify

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: Fenced ``python`` blocks in README.md, in file order.
_PYTHON_BLOCK = re.compile(r"```python\n(.*?)```", re.S)

#: The ``text`` block under "Status codes": ``name:`` starts a list, an indented line
#: continues it, ``(N times)`` repeats a code and ``(none)`` marks an empty list.
_STATUS_BLOCK = re.compile(r"```text\n(state:.*?)```", re.S)

#: The Size cost row: "About 7 KB of UTF-8 per mark".
_SIZE_CLAIM = re.compile(r"About (\d+) KB of UTF-8 per mark")

#: Each block a test below runs after the quickstart, found by a string only it holds.
_EXPIRY_BLOCK = "not_valid_after_utc"
_TRUST_BLOCK = "def is_trusted"
_DISCLOSURE_BLOCK = 'assertion("c2pa.ai-disclosure")'

#: How the README heads a block that reuses the quickstart's names.
_CONTINUES = "# Continues the quickstart"

#: How far "about N KB" may sit from N thousand bytes and still be the right round number.
_ABOUT = 500

#: How much a mark's cost may grow over a 100,000-character text and still be "nearly
#: constant". The manifest records byte offsets, so a longer text costs a few bytes more.
_NEARLY_CONSTANT = 100


def _readme() -> str:
    return (ROOT / "README.md").read_text("utf-8")


def _readme_blocks() -> list[str]:
    return _PYTHON_BLOCK.findall(_readme())


def _block_containing(marker: str) -> str:
    return next(block for block in _readme_blocks() if marker in block)


def _run(block: str, name: str, namespace: dict[str, object]) -> None:
    exec(compile(block, f"README.md[{name}]", "exec"), namespace)  # noqa: S102 -- running the docs IS the test


def _quickstart() -> dict[str, object]:
    """Run the first block alone, as a reader pasting it would."""
    namespace: dict[str, object] = {}
    _run(_readme_blocks()[0], "quickstart", namespace)
    return namespace


def _result(namespace: dict[str, object]) -> Verdict:
    result = namespace["result"]
    assert isinstance(result, Verdict)
    return result


def _readme_status_lists() -> dict[str, list[str]]:
    found = _STATUS_BLOCK.search(_readme())
    assert found is not None, "the status-code block is gone, or no longer starts with 'state:'"
    lists: dict[str, list[str]] = {}
    key = ""
    for line in found.group(1).splitlines():
        entry = line
        if not line.startswith(" "):
            key, _, entry = line.partition(":")
            lists[key] = []
        entry = entry.strip()
        if entry in {"", "(none)"}:
            continue
        code, _, repeat = entry.partition(" (")
        lists[key] += [code] * (int(repeat.removesuffix(" times)")) if repeat else 1)
    return lists


def test_every_readme_python_block_at_least_parses() -> None:
    """Not every block can EXECUTE.

    One shows lines that misread a result and uses a ``result`` it does not define;
    others read a ``document.txt`` or a ``signing-key.pem`` that no reader has. Those
    still have to be valid Python, which is what this holds. The runnable blocks are
    held by the tests below.
    """
    blocks = _readme_blocks()
    assert blocks, "no python blocks found; the fence pattern has drifted from the file"
    for index, block in enumerate(blocks):
        compile(block, f"README.md[python block {index}]", "exec")


def test_the_readme_quickstart_runs_as_written() -> None:
    """Run the first pasted block alone, then its later shelf-life continuation."""
    namespace = _quickstart()
    assert _result(namespace).state is Provenance.VALID

    # The shelf-life block continues this namespace -- it reads `leaf`, `marked` and
    # `datetime` from the quickstart, which is what a reader scrolling down has.
    _run(_block_containing(_EXPIRY_BLOCK), "shelf life", namespace)

    # Use the block's own values so its arithmetic remains under test.
    leaf, marked = namespace["leaf"], namespace["marked"]
    inside, after = namespace["inside"], namespace["after"]
    assert isinstance(leaf, x509.Certificate)
    assert isinstance(marked, str)
    assert isinstance(inside, datetime.datetime)
    assert isinstance(after, datetime.datetime)

    assert inside < leaf.not_valid_after_utc < after, "the two instants must straddle expiry"
    assert verify(marked, context=VerifyContext(now=inside)).state is Provenance.VALID
    expired = verify(marked, context=VerifyContext(now=after))
    assert expired.state is Provenance.INVALID

    # "Certificate expiry" says an expired certificate is the ONLY failure, and that the
    # text still matches its hash: INVALID here does not mean edited.
    assert [status.code for status in expired.failure] == [StatusCode.CLAIM_SIGNATURE_OUTSIDE_VALIDITY]
    assert StatusCode.DATA_HASH_MATCH in [status.code for status in expired.success]


def test_every_block_that_continues_the_quickstart_is_run() -> None:
    """The Quickstart lead: this module runs each later block that starts "Continues the quickstart".

    A new block with that heading and no test to run it would make the sentence false,
    and so would a block this module runs without that heading.
    """
    continuing = [block for block in _readme_blocks()[1:] if block.startswith(_CONTINUES)]
    run = [_block_containing(marker) for marker in (_EXPIRY_BLOCK, _TRUST_BLOCK, _DISCLOSURE_BLOCK)]
    assert sorted(continuing) == sorted(run)


def test_the_readme_status_lists_match_the_quickstart() -> None:
    """The block under "Status codes" is what the quickstart mark reports.

    The expected side is the README's own text, parsed. Order within a list is not part
    of the claim, so both sides are sorted.
    """
    result = _result(_quickstart())
    actual = {
        "state": [result.state.value],
        "success": sorted(str(status.code) for status in result.success),
        "failure": sorted(str(status.code) for status in result.failure),
        "informational": sorted(str(status.code) for status in result.informational),
    }
    stated = {key: sorted(codes) for key, codes in _readme_status_lists().items()}
    assert stated == actual


def test_the_readme_trust_example_reaches_trusted() -> None:
    """The "Reaching TRUSTED" block, run after the quickstart as a reader would."""
    namespace = _quickstart()
    _run(_block_containing(_TRUST_BLOCK), "reaching TRUSTED", namespace)
    assert _result(namespace).state is Provenance.TRUSTED


def test_the_readme_disclosure_example_reads_the_declared_model_type() -> None:
    """The "What a mark declares" block, and the value its comment promises."""
    namespace = _quickstart()
    printed = io.StringIO()
    with contextlib.redirect_stdout(printed):
        _run(_block_containing(_DISCLOSURE_BLOCK), "what a mark declares", namespace)
    # C2PA Table 12's generic value, which is what ModelType.GENERIC must write.
    assert printed.getvalue() == "c2pa.types.model\n"


def test_the_readme_size_cost_matches_the_quickstart_mark() -> None:
    """The Size cost row: about N KB per mark, nearly constant in text length."""
    found = _SIZE_CLAIM.search(_readme())
    assert found is not None, "the Size cost row no longer states a figure in this form"
    stated = int(found.group(1)) * 1000

    namespace = _quickstart()
    marked, signer, disclosure = namespace["marked"], namespace["signer"], namespace["disclosure"]
    assert isinstance(marked, str)
    assert isinstance(signer, Signer)
    assert isinstance(disclosure, Disclosure)

    cost = len(marked.encode("utf-8")) - len(strip(marked).encode("utf-8"))
    assert abs(cost - stated) <= _ABOUT, f"a mark costs {cost} bytes; the README says about {stated}"

    long_text = "x" * 100_000
    long_cost = len(embed(long_text, signer, disclosure).encode("utf-8")) - len(long_text)
    assert abs(long_cost - cost) <= _NEARLY_CONSTANT, f"{cost} bytes on a short text, {long_cost} on a long one"
