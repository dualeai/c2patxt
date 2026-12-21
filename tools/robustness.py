"""Adversarial robustness battery for A.8 text marking.

RUN MANUALLY, NOT IN CI. It needs the PAN'26 corpus, which the test suite cannot
fetch: verification is offline by design and the suite runs with --disable-socket.

    curl -sSL -o train.jsonl \\
      "https://zenodo.org/records/18620130/files/train.jsonl?download=1"
    uv run python -m tools.robustness train.jsonl

CORPUS: PAN'26 Text Watermarking, zenodo.org/records/18620130,
DOI 10.5281/zenodo.18620130, CC-BY-4.0, 300 records, md5 of train.jsonl
777a1f5376eb6e0d5b54db2acff8c3ff.

WHAT THIS MEASURES
------------------
For each attack, two fractions of the marked documents: those that still verify (at
least VALID), and those where the mark is still found. Only the two rows in
``_GATES`` are pass/fail; the rest are measurements. A hard binding is not a
watermark and is not expected to survive an edit of the text.

No balanced accuracy: for an A.8 hard binding the true-negative rate is near 1.0, so
it would only repeat the true-positive rate. The script prints the modelled
false-positive probability instead.

The attacks are fixed rewrites derived from those published by
writerslogic/c2pa-text-binding, without duplicates. Each label says what the script
does; no model or translation service runs.

ONE CORPUS. Results from one dataset do not transfer to others.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import sys
import unicodedata
from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from c2patxt import Provenance, embed, verify
from c2patxt.constants import MARKER, VS_HIGH_BASE, VS_LOW_BASE
from c2patxt.signing import Signer
from tests.conftest import DISCLOSURE, build_certificate

#: Every code point A.8 can place in a document, plus U+200B-U+200F, which a
#: sanitiser is likely to strip with them. Built from escapes: invisible characters in
#: source cannot be reviewed.
_INVISIBLE = (
    f"{MARKER}\u200b-\u200f{chr(VS_LOW_BASE)}-{chr(VS_LOW_BASE + 15)}{chr(VS_HIGH_BASE)}-{chr(VS_HIGH_BASE + 239)}"
)
_SELECTORS = re.compile(f"[{_INVISIBLE}]")
_CORPUS_MD5 = "777a1f5376eb6e0d5b54db2acff8c3ff"
_CORPUS_RECORDS = 300


def identity(text: str) -> str:
    return text


def strip_invisibles(text: str) -> str:
    """Remove U+FEFF, U+200B-U+200F and every A.8 selector. The carrier cannot survive it."""
    return _SELECTORS.sub("", text)


def nfkd_casefold_whitespace(text: str) -> str:
    """NFKD, casefold and whitespace collapse of the VISIBLE text; the mark is untouched.

    The gate is on `located`, not `verified`. The rewrite changes the hashed bytes, so
    the binding is expected to fail; the mark must still be found. This row does not normalize
    the mark itself: tests/test_regressions.py::test_no_normalization_form_removes_the_mark
    checks that.
    """
    visible, _, mark = text.partition(MARKER)
    folded = " ".join(unicodedata.normalize("NFKD", visible).casefold().split())
    return folded + MARKER + mark if mark else folded


def truncate_half(text: str) -> str:
    visible, _, mark = text.partition(MARKER)
    return visible[: len(visible) // 2] + MARKER + mark if mark else visible


def excerpt_30(text: str) -> str:
    visible, _, mark = text.partition(MARKER)
    start = len(visible) // 3
    return visible[start : start + int(len(visible) * 0.3)] + MARKER + mark if mark else visible


def delete_word_indexes_divisible_by_seven(text: str) -> str:
    """Delete zero-based word indexes 0, 7, 14, and so on."""
    visible, _, mark = text.partition(MARKER)
    words = visible.split()
    kept = [word for index, word in enumerate(words) if index % 7]
    return " ".join(kept) + MARKER + mark if mark else " ".join(kept)


def case_flip_every_twentieth_character(text: str) -> str:
    """Swap case at character indexes 0, 20, 40, ... when that character is alphabetic."""
    visible, _, mark = text.partition(MARKER)
    chars = list(visible)
    for i in range(0, len(chars), 20):
        if chars[i].isalpha():
            chars[i] = chars[i].swapcase()
    return "".join(chars) + MARKER + mark if mark else "".join(chars)


def synthetic_word_substitution(text: str) -> str:
    """Apply three fixed visible-word replacements; no model or translation runs."""
    visible, _, mark = text.partition(MARKER)
    reworded = visible.replace(" the ", " a ").replace(" is ", " was ").replace(" and ", " plus ")
    return reworded + MARKER + mark if mark else reworded


def whitespace_collapse(text: str) -> str:
    """Collapse whitespace in the visible text; the mark is untouched.

    CARRIER SURVIVAL IS NOT PROVENANCE SURVIVAL: the mark is still found, and the
    binding fails wherever the visible text changed. ``str.split()`` also splits on
    U+00A0, and every corpus document is one line, so on this corpus the row measures
    NBSP folding, not reflow (docs/robustness.md).
    """
    visible, _, mark = text.partition(MARKER)
    collapsed = " ".join(visible.split())
    return collapsed + MARKER + mark if mark else collapsed


ATTACKS: dict[str, Callable[[str], str]] = {
    "identity": identity,
    "NFKD + casefold + whitespace collapse": nfkd_casefold_whitespace,
    "strip invisible characters": strip_invisibles,
    "truncate to 50%": truncate_half,
    "excerpt 30%": excerpt_30,
    "delete word indexes 0, 7, 14, ...": delete_word_indexes_divisible_by_seven,
    "case flip every 20th character": case_flip_every_twentieth_character,
    "synthetic word substitution": synthetic_word_substitution,
    "whitespace collapse (NBSP folding)": whitespace_collapse,
}

#: Rows that gate, and the column each gates on. identity gates `verified`: our own
#: output must verify. The NFKD row gates `located`: rewriting the visible text must
#: not hide the mark, while the binding is expected to fail.
_GATES = {"identity": "verified", "NFKD + casefold + whitespace collapse": "located"}


def load_documents(path: pathlib.Path) -> list[str]:
    """Load exactly the published PAN'26 corpus used for the reported table."""
    raw = path.read_bytes()
    digest = hashlib.md5(raw, usedforsecurity=False).hexdigest()
    if digest != _CORPUS_MD5:
        msg = f"{path} has md5 {digest}; expected the published PAN'26 corpus {_CORPUS_MD5}"
        raise ValueError(msg)

    documents: list[str] = []
    for line_number, line in enumerate(raw.decode("utf-8").splitlines(), start=1):
        if not line.strip():
            msg = f"{path}:{line_number}: blank records are not allowed"
            raise ValueError(msg)
        record: object = json.loads(line)
        match record:
            case {"text": str(text)}:
                documents.append(text)
            case _:
                msg = f"{path}:{line_number}: each JSON record must be an object with a string text field"
                raise ValueError(msg)

    if len(documents) != _CORPUS_RECORDS:
        msg = f"{path} has {len(documents)} records; expected {_CORPUS_RECORDS}"
        raise ValueError(msg)
    return documents


def main(path: pathlib.Path) -> int:
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    signer = Signer(private_key=key, certificates=(build_certificate(key),))

    documents = load_documents(path)
    marked = [embed(doc, signer, DISCLOSURE) for doc in documents]
    character_count = sum(map(len, documents))
    print(f"corpus: {path.name}, md5 {_CORPUS_MD5}, {len(documents)} documents, {character_count} characters\n")

    attack_width = 32
    for name in ATTACKS:
        attack_width = max(attack_width, len(name))
    print(f"{'attack':{attack_width}} {'verified':>9} {'located':>9}")
    print("-" * (attack_width + 20))
    failures: list[str] = []
    for name, attack in ATTACKS.items():
        verified = located = 0
        for text in marked:
            attacked = attack(text)
            # verify() does not raise on hostile text, so an exception here is a bug:
            # let it stop the run rather than count as a zero.
            verdict = verify(attacked)
            if verdict.state is not Provenance.UNMARKED:
                located += 1
            if verdict.at_least(Provenance.VALID):
                verified += 1
        rates = {"verified": verified / len(marked), "located": located / len(marked)}
        print(f"{name:{attack_width}} {rates['verified']:9.3f} {rates['located']:9.3f}")
        gate = _GATES.get(name)
        if gate is not None and rates[gate] < 1.0:
            failures.append(f"{name}: {gate}={rates[gate]:.3f}, expected 1.000 -- the codec is broken")

    print(
        "\nanalytic false-positive probability: a false positive requires U+FEFF followed by\n"
        "eight variation selectors decoding to 0x4332504154585400. Treating each selector as\n"
        "uniform over the 256 reachable values, that is 256**-8 = 2**-64 per U+FEFF in the\n"
        "corpus. This is an analytic candidate-detection model, not a measured natural-language\n"
        "false-positive rate."
    )

    print("\nCARRIER SURVIVAL IS NOT PROVENANCE SURVIVAL. Compare the two columns: the")
    print("whitespace-collapse row keeps the mark LOCATABLE while the binding fails,")
    print("because the visible bytes changed. A table headed 'survival' hides that")
    print("unless both columns are shown.")

    for failure in failures:
        print(f"\nFAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(main(pathlib.Path(sys.argv[1])))
