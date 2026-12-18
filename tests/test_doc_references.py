"""Resolve links, repository paths and vector filenames in repository documentation.

This checks file and symbol identity. It does not grade prose or infer whether a cited
file supports the sentence that names it.
"""

from __future__ import annotations

import ast
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors"
README = ROOT / "README.md"

#: Files named in the vector documentation that belong to somebody else. Unicode's
#: NormalizationTest.txt is the format our own vector file is modelled on.
_NOT_OURS = frozenset({"NormalizationTest.txt"})

#: Every Markdown document tracked in the repository. Package contents are owned by
#: setuptools and the release workflow, as in hpke-http; this is not an sdist inventory.
DOCUMENTS = sorted(
    path
    for path in ROOT.rglob("*.md")
    if not any(part.startswith(".") or part in {"build", "dist", "htmlcov", "node_modules"} for part in path.parts)
)

#: ``[text](target)`` where target is not a URL, a mailto, or a bare in-page anchor.
_RELATIVE_LINK = re.compile(r"\[[^\]]*\]\((?!https?://|mailto:|#)([^)\s]+)\)")

#: A backticked token naming a file in THIS repository: it starts at one of our own
#: top-level directories and ends in an extension we ship.
#:
#: Anchored so paths quoted from external specifications and repositories are not
#: mistaken for files in this checkout.
_REPO_PATH = re.compile(
    r"`((?:src|tests|docs|tools|cicd|\.github)/[A-Za-z0-9_./-]*[A-Za-z0-9_-]"
    r"\.(?:py|md|txt|json|toml|yml|cbor|edn|pem))(?:\:\:([A-Za-z_][A-Za-z0-9_]*))?`"
)

#: A bare filename or glob, resolved against the document's OWN directory.
#:
#: This covers provenance references such as `mt7.cbor` and `sign1-*`, which the
#: repository-qualified pattern above does not match.
#:
#: Applied only under tests/vectors/, where a bare name means a file beside the
#: provenance or vector document. Shipped docs use repository-qualified paths.
#: Restricted to data extensions and globs without a slash, so a media type like
#: `text/*` and a clause like `A.8.7.3` are not mistaken for files.
_LOCAL_FILE = re.compile(r"`([A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:cbor|edn|json|pem|txt))`")
_LOCAL_GLOB = re.compile(r"`([A-Za-z0-9_][A-Za-z0-9_-]*\*[A-Za-z0-9_.-]*)`")

#: A link from README.md into this repository, as an absolute URL, with its optional
#: ``#anchor``. README.md is also the PyPI long description, where a relative link has
#: no base to resolve against.
_REPOSITORY_URL = re.compile(r"\]\(https://github\.com/dualeai/c2patxt/blob/main/([^)#\s]+)(?:#([^)\s]+))?\)")

#: ``[text](#anchor)``: a link to a heading on the same page.
_PAGE_ANCHOR = re.compile(r"\]\(#([^)\s]+)\)")

#: Fenced code, removed before headings are read: a shell comment is not a heading.
_FENCE = re.compile(r"^```.*?^```", re.S | re.M)
_HEADING = re.compile(r"^#{1,6} +(.+?) *$", re.M)


def _document_ids() -> list[str]:
    return [str(path.relative_to(ROOT)) for path in DOCUMENTS]


def _resolve_path(document: pathlib.Path, name: str) -> pathlib.Path | None:
    for candidate in (ROOT / name, document.parent / name):
        if candidate.exists():
            return candidate
    return None


def _heading_anchors(document: pathlib.Path) -> set[str]:
    """The anchors GitHub derives from a document's headings.

    Lowercase, drop every character that is not a letter, digit, space, hyphen or
    underscore, then turn each space into a hyphen.
    """
    text = _FENCE.sub("", document.read_text("utf-8"))
    return {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in _HEADING.findall(text)}


def _has_top_level_symbol(path: pathlib.Path, symbol: str) -> bool:
    tree = ast.parse(path.read_text("utf-8"), filename=str(path))
    return any(
        isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) and node.name == symbol
        for node in tree.body
    )


@pytest.mark.parametrize("document", DOCUMENTS, ids=_document_ids())
def test_every_relative_link_resolves(document: pathlib.Path) -> None:
    """A link to a file we moved or deleted is a dead end for whoever follows it."""
    broken = [
        target
        for target in _RELATIVE_LINK.findall(document.read_text("utf-8"))
        if not (document.parent / target.split("#", 1)[0]).exists()
    ]
    assert not broken, f"{document.relative_to(ROOT)} links to missing: {broken}"


@pytest.mark.parametrize("document", DOCUMENTS, ids=_document_ids())
def test_every_backticked_repository_path_exists(document: pathlib.Path) -> None:
    """The half that catches a provenance file naming a vector that is not there."""
    text = document.read_text("utf-8")
    missing: list[str] = []
    for name, symbol in _REPO_PATH.findall(text):
        path = _resolve_path(document, name)
        if path is None:
            missing.append(name)
        elif symbol and (path.suffix != ".py" or not _has_top_level_symbol(path, symbol)):
            missing.append(f"{name}::{symbol}")
    if VECTORS in document.parents:
        missing += [
            name
            for name in _LOCAL_FILE.findall(text)
            if name not in _NOT_OURS and not (document.parent / name).exists()
        ]
        missing += [pattern for pattern in _LOCAL_GLOB.findall(text) if not any(document.parent.glob(pattern))]
    assert not missing, f"{document.relative_to(ROOT)} names missing paths: {sorted(set(missing))}"


def test_the_readme_has_no_relative_links() -> None:
    """README.md is also the PyPI page, where a relative link leads nowhere."""
    assert _RELATIVE_LINK.findall(README.read_text("utf-8")) == []


def test_every_readme_link_into_the_repository_resolves() -> None:
    """An absolute repository URL names a file in this checkout, and its anchor a heading.

    A link to a heading on the README itself must name one of its headings too.
    """
    text = README.read_text("utf-8")
    links = _REPOSITORY_URL.findall(text)
    assert links, "no repository links found; the URL pattern has drifted from the file"

    broken: list[str] = []
    for name, anchor in links:
        target = ROOT / name
        if not target.is_file():
            broken.append(name)
        elif anchor and anchor not in _heading_anchors(target):
            broken.append(f"{name}#{anchor}")
    own = _heading_anchors(README)
    broken += [f"#{anchor}" for anchor in _PAGE_ANCHOR.findall(text) if anchor not in own]
    assert not broken, f"README.md links to missing files or headings: {broken}"
