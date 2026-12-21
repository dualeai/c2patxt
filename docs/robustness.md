# Robustness

Reproduce with:

```console
$ curl -sSL -o train.jsonl \
    "https://zenodo.org/records/18620130/files/train.jsonl?download=1"
$ md5 -q train.jsonl   # 777a1f5376eb6e0d5b54db2acff8c3ff  (md5sum on Linux)
$ uv run python -m tools.robustness train.jsonl
```

**Corpus:** PAN'26 Text Watermarking, [zenodo.org/records/18620130](https://zenodo.org/records/18620130),
DOI 10.5281/zenodo.18620130, CC-BY-4.0. 300 documents, 701,594 characters.
Measured 2026-08-05 and reproduced 2026-08-09 against the checksum above.

## Results

| Attack | Still verifies | Mark still found |
| --- | ---: | ---: |
| identity | **1.000** | 1.000 |
| NFKD + casefold + whitespace collapse | 0.000 | **1.000** |
| strip invisible characters | 0.000 | 0.000 |
| truncate to 50% | 0.000 | 1.000 |
| excerpt 30% | 0.000 | 1.000 |
| delete word indexes 0, 7, 14, ... | 0.000 | 1.000 |
| case flip every 20th character | 0.000 | 1.000 |
| synthetic word substitution | 0.000 | 1.000 |
| whitespace collapse (NBSP folding) | 0.500 | 1.000 |

The command exits nonzero if a bold cell falls below 1.000; every other cell is a
measurement. CI does not download the corpus or repeat the run. It checks the corpus
checksum and record count, the attack list, each attack's rewrite, this table and
which cells are gates.

## Read the two columns separately

A mark can survive while its binding fails.

- **Mark still found** asks whether the variation-selector run survived.
- **Still verifies** asks whether the hard binding held.

The **whitespace collapse (NBSP folding)** row keeps every selector and rewrites the
visible text. It reads 0.500 because of the corpus:

| | count |
| --- | ---: |
| documents | 300 |
| containing a newline | **0** |
| containing U+00A0 | **150** (444 occurrences) |
| altered by `" ".join(text.split())` | **150** |

Every document is already one line, and `str.split()` treats U+00A0 as whitespace. The
150 documents whose binding fails are exactly those containing a non-breaking space.

## Why most rows are 0.000

**A hard binding is not a watermark.** It is a cryptographic hash over the NFC form of
the covered text, so an edit that changes that NFC form invalidates it. A canonically
equivalent rewrite keeps the hash input, but if it changes the byte length before the
mark, the recorded exclusion range no longer names the mark.

This corpus does not answer whether a deployment meets EU AI Act Article 50(2). That is
a legal and deployment question.

Read the NFKD row first: 0.000 in the first column and 1.000 in the second, by design.
Casefolding and collapsing whitespace rewrite the hashed text, so the binding must
fail. The mark must not disappear, and it does not: U+FEFF and every variation selector
have combining class 0 and no decomposition mapping, canonical or compatibility, so no
normalization form removes them.
`tests/test_regressions.py::test_no_normalization_form_removes_the_mark` checks this on
every commit.

## False positives

We do not report balanced accuracy. For a hard binding the true-negative rate is near
1.0, so balanced accuracy would follow the true-positive rate and add nothing to the
table.

Under a model where each selector byte is independent and uniform over 256 values,
U+FEFF followed by eight selectors decoding to `0x4332504154585400` has probability
2⁻⁶⁴ per U+FEFF. This is a model, not a measured natural-language false-positive rate.
A candidate is not a credential: the wrapper and signed manifest must still parse and
verify.

## Limitations

- **One corpus.** Results from one dataset do not transfer to others; the attack
  harness we took the list from states the same limit.
- **The transforms are literal rewrites.** Synthetic word substitution applies three
  fixed replacements. No model-backed paraphrase or translation ran.
- **This is not a cryptanalysis benchmark.** The transforms test carrier and binding
  behaviour, not key recovery, claim-signature forgery or post-quantum security.
- **Copy-paste through other applications is untested.** We have not tested Slack,
  Notion, Discord, Google Docs or X, and we do not repeat vendor claims about them.
