# A.8 conformance vectors

This folder holds wire-format conformance vectors for C2PA Technical Specification 2.4
(2026-04-01), HTML build `c7e55d5a`, Annex A.8, "Embedding Manifests into Unstructured
Text". We wrote the records ourselves from the A.8 rules, so that an implementation in
any language can test its wire format against them.

A.8 calls the run of characters that carries a manifest (U+FEFF, then variation
selectors) the *wrapper*. The c2patxt [README](../../README.md) calls it the *mark*;
this page and the vector file use A.8's word.

The vector file is [`A8ConformanceTest-2.0.0.txt`](A8ConformanceTest-2.0.0.txt), under
CC0. You can read it without any c2patxt code. Its header gives the C2PA wire rules (1
to 8) and the flag vocabulary. It also gives one local security policy that A.8 does
not state, rule 9: a corrupt wrapper earlier in the text does not hide a later intact
one.

## What the vectors cover

The file holds 6 `embed` records and 23 `extract` records, with four statuses: `OK`,
`NONE`, `manifest.text.corruptedWrapper` and `manifest.text.multipleWrappers`. They
cover the A.8 wire format: the wrapper's framing (the 13-byte header that gives the
manifest's length), the mapping from bytes to variation selectors, detection, and
malformed input.

The manifest's contents, the hash of the text (C2PA's *hard binding*) and signatures
need a signing key, so c2patxt's own test suite covers them rather than the vectors.
`tests/test_vector_file.py::test_the_signed_manifest_bytes_are_exactly_what_they_were`
pins the SHA-256 of one signed manifest built from fixed inputs.

`cbor/` and `cose/` hold test files from the CBOR and COSE working groups: CBOR is the
binary encoding the manifest uses; COSE is its signature format.

## Reading the file

Each record is one line of seven fields, separated by semicolons: `id`, `op`,
`text_hex`, `payload_hex`, `expect_hex`, `status` and `flags`. To read it:

1. Discard everything from the first `#` on the line, then trim.
2. Skip blank lines, and lines that start with `@` (section markers such as `@Part1`).
3. Split on `;` into seven fields, and trim each.
4. Hex-decode `text_hex`, `payload_hex` and `expect_hex`. An empty field is no bytes.
5. Split `flags` on `,`.

Do it in that order: some comments contain a semicolon. [`loader.py`](loader.py) beside
this file is the parser c2patxt's test suite uses.

An `embed` record says `embed(text_hex, payload_hex) == expect_hex` (header rule 2). It
tests only the step that appends a wrapper to text. c2patxt's own `embed` also converts
the text to NFC and builds and signs the manifest; a record leaves those steps out, so
its text need not be in NFC.

The data is US-ASCII, with no byte-order mark. The invisible characters under test
appear only as hex, so an editor or review tool cannot change them unseen. Unicode's
`NormalizationTest.txt` follows the same rule.
`tests/test_vector_file.py::test_data_portion_is_pure_ascii` and
`tests/test_vector_file.py::test_file_has_no_byte_order_mark` check it.

## Licence

The vector file is CC0 1.0; see [LICENSE](LICENSE). That is more permissive than
c2patxt's Apache-2.0 on purpose, so that any implementation under any licence can copy
it without owing attribution.

`cbor/` (BSD-2-Clause) and `cose/` (Unlicense) keep their upstream licences; see
[cbor/PROVENANCE.md](cbor/PROVENANCE.md) and [cose/PROVENANCE.md](cose/PROVENANCE.md).
Take the vector file alone if you want only CC0 data.

## Versioning

The version is in the filename and on line 1. We never change or reuse a record id; a
retired record stays in the file as a commented-out line that says why.

- **MAJOR**: an expected value changed, a record was removed, or the signed manifest
  bytes c2patxt emits changed. A change to those bytes is also a MAJOR version of
  c2patxt; before 1.0 that is its second number (v0.1.2 to v0.2.0). A consumer may now
  fail, or need to pin a release.
- **MINOR**: records added.
- **PATCH**: comments or flags only; data bytes unchanged.

Vector file 2.0.0 ships with c2patxt v0.2.0, whose signed manifest bytes differ from
v0.1.x. The records in 2.0.0 hold the same data as those in 1.2.1, which shipped with
v0.1.2; only comments changed. The vector file's major version moved with c2patxt so
that a consumer can pin both at one boundary.

## Changing the file

We write the file by hand; nothing generates it. To add a record, give it a new id,
add it to `_EXPECTED_VECTOR_INVENTORY` in `tests/test_vector_file.py` in file order,
document any new flag in the header, and bump MINOR.

`tests/test_vector_file.py::test_embed_records_match_the_spec_formula` rebuilds every
`embed` record from the A.8 formula without importing c2patxt.
`tests/test_selectors.py::test_embed_vectors_reproduce`,
`tests/test_locate.py::test_extract_vectors_locate_as_specified` and
`tests/test_locate.py::test_conformance_rule_6_locator_round_trip` run the records
against c2patxt.
