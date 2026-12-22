# Four ambiguities in Annex A.8

Four places where C2PA 2.4 Annex A.8 permits different wire interpretations, drafted
as issues for `c2pa-org/specifications`. All quotations are from 2.4 build `c7e55d5a`.
How c2patxt resolves each one is in [deviations.md](deviations.md).

**Not yet filed.** Filing is a public act on behalf of Duale AI, so a maintainer must
approve it.

---

## Issue 1 — A.8.7.3 contradicts 15.12.1.3.1 on the hash ordering

**Title:** `A.8.7.3 contradicts 15.12.1.3.1 on normalization order, producing different hashes`

A.8.7.3 says *"perform normalization before calculating offsets"*. 15.12.1.3.1 steps
5–7 remove the wrapper bytes **first**, then normalize to NFC, then encode and hash.
The two produce different bytes whenever the wrapper is not a suffix, because U+FEFF
is a starter and blocks composition across itself.

Computed from the Unicode Character Database:

| Text | Remove first | Normalize first |
| --- | --- | --- |
| `a` + wrapper + U+0301 | `c3 a1` | `61 cc 81` |
| U+1100 + wrapper + U+1161 | `ea b0 80` | `e1 84 80 e1 85 a1` |
| `A` + wrapper + U+030A | `c3 85` | `41 cc 8a` |

A.8.5 delegates the normative procedure to the Validation clause, so a reader can
resolve it, but the contradictory sentence remains in the 2.4 build.

**Suggested fix:** delete the sentence from A.8.7.3, or replace it with an explicit
cross-reference to 15.12.1.3.1.

---

## Issue 2 — A.8.2.2 never states endianness

**Title:** `A.8.2.2 does not state the byte order of magic and manifestLength`

A.8.2.2 declares `unsigned int(64) magic`, `unsigned int(8) version` and
`unsigned int(32) manifestLength` in ISO-BMFF class syntax, and neither the clause nor
its prose states a byte order.

A little-endian writer produces a visibly wrong magic, `\0TXTAP2C`. **A little-endian
`manifestLength` is not visible**: it gives only a wrong length. The ISO BMFF and JUMBF
boxes around this field are big-endian.

**Suggested fix:** add "All multi-byte fields are big-endian." to A.8.2.2.

---

## Issue 3 — Is U+FEFF inside the exclusion range?

**Title:** `A.8 does not say whether the U+FEFF marker is inside the hash exclusion range`

A.8.2.2 defines the wrapper structure beginning at `magic`. A.8.4.2 tells a validator
to scan for the preceding U+FEFF. No clause states whether the `c2pa.hash.data`
exclusion covers it.

The two readings differ by exactly 3 UTF-8 bytes. A producer and validator that choose
differently will report a hash mismatch with no diagnostic that identifies this
choice.

**Suggested fix:** state the required boundary in A.8.5.

---

## Issue 4 — Five incompatible statements about multiple wrappers

**Title:** `Five clauses give incompatible rules for text containing more than one wrapper`

| Clause | Says |
| --- | --- |
| A.8.2.1 | "Quantity: Zero or one" |
| A.8.4.1 | select the wrapper by matching the exclusions |
| A.8.7.1 | `manifest.text.multipleWrappers` — "More than one …" |
| 15.5.2.1 | plural manifest stores are all invalid |
| 15.12.1.3.1 | "If more than one wrapper **matches the exclusions**, reject with `manifest.text.multipleWrappers`" |

The last is narrower than the rest: it rejects plurality only among wrappers that
match the exclusion range. For an appended wrapper that does not match, it selects the
first wrapper, whose data hash covers the appended bytes, so the text fails as
`assertion.dataHash.mismatch`
(`tests/test_verify.py::test_an_appended_wrapper_is_covered_when_only_the_first_exclusion_matches`).
A validator that follows A.8.2.1 or A.8.7.1 reports `manifest.text.multipleWrappers`
for the same text. Both reject it, with different codes.

**Suggested fix:** state one rule in A.8.2.1 and have the other clauses reference it.
