# c2patxt

Sign AI-generated text with C2PA Content Credentials, and check it.

c2patxt is Duale AI's implementation of C2PA text marking, as a Python library. It
appends a signed *manifest* to plain text: a record stating that an AI model generated
the text. *Content Credentials* is C2PA's name for that record when a user sees it. A
*mark* carries the manifest: the character U+FEFF, then a run of Unicode variation
selectors. These characters are designed not to display; whether they stay hidden
depends on the software that shows the text.

- `embed` signs with your Ed25519 key and appends the mark. It first converts the text
  to NFC, the Unicode form that writes `é` as one code point rather than `e` plus an
  accent; the signature covers that form.
- `verify` checks the signature and the mark's tie to the text. It needs no key or
  account, makes no network calls of its own, and returns `TRUSTED`, `VALID`, `INVALID`
  or `UNMARKED`. A correct mark made with a self-signed certificate verifies as `VALID`.
  `TRUSTED` needs trust anchors you supply (the certificates you choose to trust) and an
  [evaluator](#reaching-trusted) that accepts the mark's certificate chain.
- `extract`, `locate` and `strip` read, find and remove a mark.
- One direct runtime dependency in the base install, `cryptography`. Tested on CPython
  3.10 to 3.14, on Linux (arm64) and macOS (`.github/workflows/test.yml`).
- [Conformance vectors](https://github.com/dualeai/c2patxt/blob/main/tests/vectors/README.md):
  one plain-text CC0 file of test records for a mark's byte layout, so an implementation
  in any language can check how it writes and reads marks.

c2patxt implements **C2PA Technical Specification 2.4 (2026-04-01), HTML build
`c7e55d5a`, Annex A.8 "Embedding Manifests into Unstructured Text"**, and is not a C2PA
consortium release. Duale AI built it for the machine-readable marking that EU AI Act
Article 50(2) asks of providers; see [Why this exists](#why-this-exists-eu-ai-act-article-502).

```console
$ pip install c2patxt
```

[Quickstart](#quickstart) ·
[Checking a document you received](#checking-a-document-you-received) ·
[What a result proves](#what-a-result-proves) ·
[Showing a result to users](#showing-a-result-to-users) · [Marking text](#marking-text) ·
[Errors](#errors) · [Properties and limits](#properties-and-limits) ·
[Why this exists: EU AI Act Article 50(2)](#why-this-exists-eu-ai-act-article-502) ·
[Specification and versions](#specification-and-versions) · [Security](#security) ·
[Documentation](#documentation) · [Build and test from source](#build-and-test-from-source) ·
[Licence](#licence)

## Quickstart

Make a signing certificate, mark text, and verify it. `tests/test_readme_examples.py`
runs this block and each later block that starts "Continues the quickstart". It also
checks the [status codes](#status-codes) and the mark size this page gives against the
mark this block makes.

```python
import datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from c2patxt import (
    C2PA_CLAIM_SIGNING_EKU,
    Disclosure,
    ModelType,
    Provenance,
    Signer,
    embed,
    verify,
)


def build_leaf(key):
    """A self-signed leaf (the certificate whose key signs) that meets C2PA's rules."""
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "your signing key")])
    start = datetime.datetime.now(tz=datetime.timezone.utc)
    end = start + datetime.timedelta(days=365)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        # Optional on a leaf; when present, cA must be false.
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        # Required: Signer raises ProfileError if Extended Key Usage is absent or
        # empty (C2PA 14.5.1.1). This value is advised, not required; see
        # "Signing certificate".
        .add_extension(x509.ExtendedKeyUsage([C2PA_CLAIM_SIGNING_EKU]), critical=False)
        .sign(key, None)  # None: Ed25519 has no separate hash to choose
    )


key = ed25519.Ed25519PrivateKey.generate()
leaf = build_leaf(key)

signer = Signer(private_key=key, certificates=(leaf,))
disclosure = Disclosure(media_type="text/plain", model_type=ModelType.GENERIC)

marked = embed("Text your model produced.", signer, disclosure)

result = verify(marked)
match result.state:
    case Provenance.TRUSTED:
        ...  # verifies, and your evaluator accepts the chain to a trust anchor
    case Provenance.VALID:
        ...  # intact and signed; nothing vouches for the signer
    case Provenance.INVALID:
        ...  # a mark is present and failed validation
    case Provenance.UNMARKED:
        ...  # no mark; says nothing about who wrote the text
```

`strip(text)` removes every mark. `extract(text)` returns the parsed manifest as a
`ManifestStore`, or `None` for unmarked text; it checks no hashes or signatures.
`locate(text)` returns the position of the first intact mark as a `Span` of UTF-8 byte
offsets, not `str` indexes; it does not parse the manifest.

`embed` refuses text that already carries a mark and raises `AlreadyMarkedError`; to
mark it again, call `embed(strip(text), signer, disclosure)`. `strip(embed(x))` returns
the NFC form of `x`, which is `x` itself when `x` is already NFC
(`tests/test_properties.py::test_strip_undoes_embed_up_to_normalization`).

Store and send `marked` as UTF-8, exactly as `embed` returned it. A byte-order mark in
front, a change of line endings, or anything after the mark, even one newline, makes the
mark verify as `INVALID`
(`tests/test_verify.py::test_a_change_made_on_save_invalidates_the_mark`).

## Checking a document you received

To check a file:

```python
# Stands alone: needs only c2patxt and the file.
import pathlib

from c2patxt import verify

result = verify(pathlib.Path("document.txt").read_bytes().decode("utf-8-sig"))
print(result.state.value)  # "trusted", "valid", "invalid" or "unmarked"
```

Read the bytes and decode them yourself. Text mode turns each `\r\n` into `\n`, so the
text before the mark gets shorter and the document verifies as `INVALID`
(`tests/test_verify.py::test_text_mode_newline_translation_invalidates_a_crlf_document`).
`"utf-8-sig"` drops a byte-order mark that some editors add when they save a file; kept,
it counts as text before the mark, and the result is `INVALID` too
(`tests/test_verify.py::test_decoding_with_utf_8_sig_drops_a_saved_byte_order_mark`).
It also removes a U+FEFF that was the first character of the signed text, which makes
such a mark `INVALID`.

## What a result proves

The manifest holds a hash of the text; C2PA calls it the *hard binding*. The signature
covers the manifest, hash included.

**`VALID` and `TRUSTED` prove** that whoever holds the signing key signed this manifest
for this text, in its NFC form, and that neither has changed since (see
[Unicode normalization](#unicode-normalization)). **They do not prove** that the text is
accurate, that what the manifest declares is true, or who the signer is. Identity
depends on the trust anchors and evaluator you supply.

**`UNMARKED` says nothing about origin.** Most text is unmarked: human writing, text from
a model that does not mark, and text whose mark was removed. Email signing (DKIM) works
the same way: unsigned mail is not forged mail.

## Showing a result to users

Your application chooses the words people see: c2patxt is a library, with no command
line or user interface. Use this wording for each state:

| State | Say | Do not say |
| --- | --- | --- |
| `TRUSTED` | "Signed with a certificate your trust policy accepts" | "Signed by «name»" unless your application obtained that identity separately |
| `VALID` | "Declares AI generation; signer not independently verified" | "Unverified", "Suspicious" |
| `INVALID` | "Carries Content Credentials that failed validation" | "Fake"; "Edited": a saved byte-order mark, new line endings, NFD conversion or an [expired certificate](#certificate-expiry) can also give `INVALID` |
| `UNMARKED` | "No Content Credentials found" | "Human-written", "Fake", "Failed" |

C2PA status codes call the certificate the *signing credential*. **`VALID` with
`signingCredential.untrusted` is the normal, correct result for a self-signed
certificate.** C2PA 14.3.5 defines *Valid* without trust; 14.3.6 adds trust as a
separate state, *Trusted*. c2patxt ships no trust anchors: you choose whom to trust.

### Branching on the state

`Verdict` has no truth value: `bool(result)` raises `TypeError`. Four states do not fit
in true and false: counting every result as true would show edited text as clean, and
counting only `VALID` and up as true would show unmarked text as fake.

```python
# result is any Verdict, such as the quickstart's.
from c2patxt import Provenance, StatusCode

# Right: name your threshold
if result.at_least(Provenance.VALID):  # True for VALID and TRUSTED results
    ...
result.raise_for_state(Provenance.VALID)  # raises ValueError below VALID

# Wrong: each line misreads some results
# unmarked is not human, and a failed mark still has a manifest
"AI-generated" if result.manifest else "Human"
StatusCode.CLAIM_SIGNATURE_VALIDATED in result.codes()  # also true on edited text
if result.failure:
    ...  # also true for a correct mark made with a self-signed certificate
```

The threshold must be `VALID` or `TRUSTED`: `UNMARKED` and `INVALID` are not levels of
assurance, so passing either raises `ValueError`.

`result.manifest` is the manifest `verify` checked. It stays set when a later check
fails, so read it only from a result that passed `at_least(Provenance.VALID)`.
`result.span` is the position, in UTF-8 bytes, of the mark that carried that manifest,
or of the first mark when several are present and none is singled out. Both are `None`
for unmarked text.

### Status codes

`result.state` answers "is this good?". The codes say which rules ran and how each came
out, in three lists: `success`, `failure` and `informational`; `result.codes()` returns
all three as one `tuple[StatusCode, ...]`. C2PA calls each statement in the manifest an
*assertion*, and the signed part that lists the assertions by hash the *claim*; status
code names use both words. The quickstart mark, verified with no `context` argument,
gives:

```text
state:         valid
success:       assertion.hashedURI.match (4 times)
               assertion.dataHash.match
               claimSignature.validated
               claimSignature.insideValidity
failure:       signingCredential.untrusted
informational: (none)
```

To say why a mark is `INVALID`, read the `code` of each `Status` in `result.failure`. Its
`explanation`, which may be `None`, is free text for debugging and can quote your
evaluator's exception: show users your own words for the code.

### Reaching `TRUSTED`

Supply trust anchors as a PEM bundle, and an evaluator that decides whether a chain
reaches one. This example trusts one exact certificate, the quickstart's own:

```python
# Continues the quickstart: uses its marked and leaf.
from cryptography.hazmat.primitives.serialization import Encoding

from c2patxt import VerifyContext, verify


class PinnedCertificate:
    def is_trusted(self, chain, anchors):
        return chain[0] in anchors  # chain is leaf first


anchors_pem = leaf.public_bytes(Encoding.PEM)  # your PEM bundle
context = VerifyContext(anchors_pem=anchors_pem, trust_evaluator=PinnedCertificate())
result = verify(marked, context=context)
```

An evaluator is any object with one method, `is_trusted(chain, anchors) -> bool` (the
`TrustEvaluator` protocol). `chain` holds the certificates the mark carries, and
`anchors` your parsed bundle. `verify` calls it only when you supply anchors, the
signature verifies and every carried certificate is inside its validity period. The
default evaluator trusts nothing, so anchors alone leave the result `VALID`. Keep the
evaluator offline: it runs inside `verify`. If it raises, the result carries
`signingCredential.untrusted`, with the exception in the explanation. For a chain issued
by a certificate authority (CA), building and checking the path is your evaluator's job.

## Marking text

The quickstart signs with a certificate it makes as it runs. In production you need a
certificate that meets the C2PA profile, your own key, and a declaration of what made
the text.

### Signing certificate

When you build a `Signer`, it checks the certificate chain against the C2PA 14.5.1.1
profile. For a certificate that breaks a rule it raises `ProfileError`, which names the
rule, so you see the problem before you sign any text. `verify` reports the same
failures as `signingCredential.invalid`. The leaf certificate must:

- carry Key Usage with `digitalSignature`, and not `keyCertSign`;
- have no Basic Constraints, or Basic Constraints with `cA` false;
- carry a non-empty Extended Key Usage (EKU) without `anyExtendedKeyUsage`,
  `id-kp-timeStamping` or `id-kp-OCSPSigning`.

`Signer` also requires an Ed25519 leaf key, the one key type `embed` signs with, and
raises `ValueError` for any other. That rule is c2patxt's, not the profile's: `verify`
accepts all seven algorithms that C2PA 13.2.1 lists.

Include `C2PA_CLAIM_SIGNING_EKU` (OID `1.3.6.1.4.1.62558.2.1`; give that number to
OpenSSL or your CA). 14.5.1.1 does not require it, but under 14.5.1.2 each verifier's
trust policy chooses which EKUs it accepts. A verifier whose policy leaves yours out
will not report `TRUSTED`; in c2patxt, your evaluator makes that choice. A leaf without
the claim-signing EKU, such as one with only `id-kp-emailProtection`, still verifies as
`VALID`
(`tests/test_trust.py::test_a_leaf_without_claim_signing_verifies_as_valid_but_untrusted`).

`Signer(..., allow_nonconformant=True)` turns the profile check off, for testing the
verifier. The full profile, including the rules for carried CA certificates, is in the
note on 14.5.1.1 under
[Core clauses](https://github.com/dualeai/c2patxt/blob/main/docs/c2pa-compatibility.md#core-clauses).

### Your own key and certificate

```python
# Stands alone: replaces the quickstart's key and signer.
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from c2patxt import Signer

key = load_pem_private_key(pathlib.Path("signing-key.pem").read_bytes(), password=None)
if not isinstance(key, Ed25519PrivateKey):
    raise TypeError("c2patxt signs with Ed25519 keys only")
chain = x509.load_pem_x509_certificates(pathlib.Path("chain.pem").read_bytes())
signer = Signer(private_key=key, certificates=tuple(chain))
```

List the leaf first, then each issuer. Leave out the root your verifiers already hold:
every certificate you pass goes into every mark and adds to its size. `Signer` raises
`ValueError` for an Ed25519 private key that does not match the leaf, and for a chain in
which a certificate was not issued by the next one. A CA-issued chain reaches `TRUSTED`
only for a verifier whose anchors and evaluator accept its root; for everyone else it
verifies as `VALID`.

`embed` raises `ValueError` if a certificate in the chain is not valid at the creation
time
(`tests/test_embed.py::test_embed_refuses_to_sign_with_a_credential_outside_its_validity`).
The creation time is now, unless you set `EmbedContext.when`; see [Options](#options).
Marks verify as `VALID` only until a certificate in the chain expires; see
[Certificate expiry](#certificate-expiry).

### What a mark declares

`Disclosure` holds what you state about the text:

- `media_type` is the text's `text/*` media type, without parameters. `text/html` and
  `text/markdown` raise `ValueError`: C2PA gives them their own carriers (Annexes A.7 and
  A.9), which c2patxt does not implement. To mark Markdown, use an implementation of
  Annex A.9: declaring it as `text/plain` would sign a false media type.
- `model_type` names the model's file format from C2PA Table 12, not the model. Use
  `ModelType.GENERIC` unless you know the format; `MODEL_TYPES` lists every value.
- `model_name` and `model_identifier` are optional; the `c2pa.ai-disclosure` assertion
  carries them as `modelName` and `modelIdentifier`.

`embed` writes exactly four assertions into the manifest
(`tests/test_embed.py::test_the_emitted_store_carries_exactly_the_four_assertions`):

- `c2pa.actions.v2`: a `c2pa.created` action whose `digitalSourceType` is IPTC's
  `trainedAlgorithmicMedia`, the term for content made by a trained model;
- `c2pa.ai-disclosure`: the model fields above;
- `c2pa.metadata`: the media type, as `dc:format`;
- `c2pa.hash.data`: the hash of the text.

To read the declaration back from a result that passed:

```python
# Continues the quickstart: uses its result and Provenance.
if result.at_least(Provenance.VALID):
    declared = result.manifest.assertion("c2pa.ai-disclosure")
    print(declared["modelType"])  # "c2pa.types.model" for ModelType.GENERIC
```

### Options

Pass `context=EmbedContext(...)` to `embed` to set any of these:

| Field | Sets | Default |
| --- | --- | --- |
| `algorithm` | Hash algorithm: `"sha256"`, `"sha384"` or `"sha512"` | `"sha256"` |
| `when` | Creation time, timezone-aware | Now |
| `manifest_uuid` | Manifest UUID, version 4 | A new UUID |
| `instance_id` | Instance ID | A new `xmp:iid:` ID |
| `generator_name`, `generator_version` | Software named as the generator | `"c2patxt"`, no version |

To get byte-identical output for the same text, signer and disclosure, pin
`manifest_uuid`, `instance_id` and `when`
(`tests/test_embed.py::test_embedding_twice_with_a_pinned_context_is_byte_identical`).
A manifest UUID names one manifest (C2PA 8.1), so never reuse one for a different
document.

## Errors

What each function does with a bad mark. A mark's *framing* is the header that opens it
and gives the manifest's length.

| Function | On a bad mark or marked text |
| --- | --- |
| `verify` | Returns a `Verdict` with state `INVALID`; does not raise |
| `locate` | Raises `MarkCorruptError` when a mark's framing is broken and no intact mark exists |
| `extract` | As `locate`, and also when the manifest does not parse or more than one mark is present |
| `strip` | Raises `MarkCorruptError` when any mark's framing is broken, even beside an intact one |
| `embed` | Raises `AlreadyMarkedError` on marked text, and `MarkCorruptError` as `locate` does |

Every function that takes text raises `UnencodableTextError` for a string with an
unpaired surrogate, which UTF-8 cannot encode. `embed` raises `TextNormalizationError`
for more than 30 combining characters in a row (`MAX_NONSTARTERS`); `verify` reports a
mark over such text as `assertion.dataHash.malformed`.

Catch `C2paTextError`: every exception c2patxt exports derives from it, `ProfileError`
included. Bad configuration raises plain `ValueError`, for example a malformed
`anchors_pem`, an unsupported `EmbedContext.algorithm`, or a certificate that is not
valid at the creation time (`EmbedContext.when`).

On a public endpoint, catch `MarkCorruptError` (from `extract`, `strip`, `locate` or
`embed`) and answer with your own message, so that its detail, such as a byte position,
does not reach the caller; see
[SECURITY.md](https://github.com/dualeai/c2patxt/blob/main/SECURITY.md#in-scope).

## Properties and limits

| Property | Answer |
| --- | --- |
| Survives copy-paste of the full text | Yes, where the application keeps variation selectors and line endings. Not tested through Slack, Notion, Discord or Google Docs |
| Detects an edit to the text while the mark remains | Yes, as `INVALID`, for any edit that changes the text's NFC form (`tests/test_properties.py` tries random insertions and same-length replacements). Removing the whole mark gives `UNMARKED` |
| Survives NFC/NFD/NFKC/NFKD | The mark does; verification fails when the conversion changes the text's NFC form, or the byte length of the text before the mark. See [Unicode normalization](#unicode-normalization) |
| Survives other transforms | [Robustness](https://github.com/dualeai/c2patxt/blob/main/docs/robustness.md) measures, on one public corpus, how often the mark is still found and how often it still verifies |
| Network calls from c2patxt's own code | None. No revocation fetch, OCSP or timestamp authority |
| Repeatable results | `verify` judges certificate validity at `VerifyContext(now=...)` when you pass it, and by default reads the clock; a custom evaluator's answer is part of the result too. See [Certificate expiry](#certificate-expiry) |
| Cryptography | Signs with Ed25519. Verifies the seven algorithms C2PA 13.2.1 lists: ES256/384/512, PS256/384/512 and Ed25519. Hashes: see [Options](#options). None is post-quantum: see [Cryptographic profile and quantum scope](https://github.com/dualeai/c2patxt/blob/main/docs/c2pa-compatibility.md#cryptographic-profile-and-quantum-scope) |
| Size cost | About 7 KB of UTF-8 per mark with the quickstart's one-certificate chain, nearly constant in text length. Each manifest byte becomes one variation selector of 3 or 4 UTF-8 bytes, so each extra certificate adds about four times its DER-encoded size |
| Thread safety | One `Signer` can mark, and `verify` can run, from many threads at once. `tests/test_embed.py::test_one_signer_marks_correctly_from_many_threads` does both on 8 threads |

### Unicode normalization

Keep marked text in NFC, the form `embed` writes. NFD writes `é` as `e` plus a combining
accent.

Conversion to NFD keeps the mark, because variation selectors have no decomposed form,
but it can make a document `INVALID` though no one changed its words. When the text
before the mark grows in bytes, the byte range the manifest records no longer points at
the mark, and `verify` reports `assertion.dataHash.malformed`
(`tests/test_normalization.py::test_decomposing_the_stored_text_invalidates_this_mark`).
NFD does not change plain ASCII text, which stays `VALID`. NFKC and NFKD keep the mark
too, but they also replace characters such as the ligature `ﬁ` with `fi`; that changes
the text's NFC form, and the result is `INVALID`
(`tests/test_normalization.py::test_replacing_a_ligature_invalidates_the_mark`).

A rewrite between spellings Unicode treats as the same text keeps the binding only when
it keeps the byte length, as when two combining accents on one letter swap order
(`tests/test_properties.py::test_a_canonically_equivalent_equal_width_rewrite_keeps_the_binding`).

### Certificate expiry

`verify` checks each certificate's validity period against the current time, or against
`VerifyContext(now=...)` when you pass it. It does not check signed timestamps (`sigTst2`
in C2PA), so a result depends on when you verify. It does not check revocation either
(C2PA 14.5.2): a mark made with a revoked certificate still verifies as `VALID`, or as
`TRUSTED` if your evaluator accepts the chain. Checking revocation is your evaluator's
job.

```python
# Continues the quickstart: uses its datetime, leaf, marked and verify.
from c2patxt import VerifyContext

inside = leaf.not_valid_after_utc - datetime.timedelta(days=1)
after = leaf.not_valid_after_utc + datetime.timedelta(days=1)

verify(marked, context=VerifyContext(now=inside)).state  # Provenance.VALID
verify(marked, context=VerifyContext(now=after)).state  # Provenance.INVALID
```

The second result fails only `claimSignature.outsideValidity`, and still lists
`assertion.dataHash.match` in `success`: the text is unchanged, and the certificate
expired between the two instants. An expired intermediate certificate has the same
effect (`tests/test_verify.py::test_an_expired_intermediate_invalidates_the_mark`).

`now` must be timezone-aware; a naive datetime raises `ValueError` when you build the
context. Without a fixed `now`, a result is correct only for the time you verified;
verify again when you need a current answer.

### Resource limits

Verification uses memory in proportion to its input. c2patxt sets no limit on input
length, because only your application knows what a reasonable request is: cap the
request size before you call `verify`. Four exported constants bound the parts an
attacker controls. We chose them; the specification does not set them.
[Deviations](https://github.com/dualeai/c2patxt/blob/main/docs/deviations.md#two-implementation-rules-outside-the-specification)
gives their values and reasons.

## Why this exists: EU AI Act Article 50(2)

Article 50(2) of the EU AI Act requires providers of AI systems that generate synthetic
text to mark it in a machine-readable form and make it detectable as artificially
generated. Their technical solutions must be effective, interoperable, robust and
reliable "as far as this is technically feasible". The obligation applies from 2 August
2026 (Reg. (EU) 2024/1689, Art. 113).

The Commission's [Guidelines on Article 50](https://digital-strategy.ec.europa.eu/en/library/guidelines-transparency-obligations-providers-and-deployers-ai-systems)
say providers "must rely on publicly-available industry standard detection solutions
that allow any third party to implement detection" (C(2026) 7702 final, 5 November
2026, para 76). c2patxt follows that route: the format is a published specification, the
conformance vectors are CC0, and checking a mark needs no key, account or service from
Duale AI.

c2patxt implements marking for text, one of several obligations in Article 50. Using it
does not by itself make a deployment compliant; that is a question for your counsel. The
exemptions, the transition dates and the legal weight of the Guidelines are in
[C2PA compatibility](https://github.com/dualeai/c2patxt/blob/main/docs/c2pa-compatibility.md#why-this-exists-eu-ai-act-article-502).

## Specification and versions

- This page cites build `c7e55d5a`, not just "2.4", because the published 2.4 HTML has
  changed without a new version number;
  [C2PA compatibility](https://github.com/dualeai/c2patxt/blob/main/docs/c2pa-compatibility.md#why-the-claim-cites-a-build-hash-and-not-just-24)
  records the source commit we reviewed.
- The specification says A.8 "remains under review and may be subject to change based
  on implementation feedback and interoperability testing".
- c2patxt's tests check it against the specification and the conformance vectors, not
  against other implementations
  ([implementation scope](https://github.com/dualeai/c2patxt/blob/main/docs/release-scope.md));
  it carries no conformance certification.
- The Python API, the names in `c2patxt.__all__`, can change in any 0.x release
  ([supported versions](https://github.com/dualeai/c2patxt/blob/main/SECURITY.md#supported-versions));
  any other name is private and can change at any time. The bytes `embed` writes
  follow a stricter rule: a change to them is a MAJOR version of c2patxt and of the
  vector file. Before 1.0, c2patxt's MAJOR is its second number:
  the last such change shipped as v0.2.0, with vector file 2.0.0. Marks made by v0.1.2
  still verify (`tests/test_vector_file.py::test_the_previous_major_wire_still_verifies`),
  and `tests/test_vector_file.py::test_the_signed_manifest_bytes_are_exactly_what_they_were`
  pins the signed manifest bytes for one fixed input.

## Security

[SECURITY.md](https://github.com/dualeai/c2patxt/blob/main/SECURITY.md) lists c2patxt's
security properties (no network calls from its own code, no settings read from the
environment or files, no log records) and says what checks each one. It also says how to
check the dependency, verify a release's attestations and report a vulnerability
privately. It is the policy that Article 24(1) of the EU Cyber Resilience Act asks of an
open-source steward.

## Documentation

| Document | Answers |
| --- | --- |
| [C2PA compatibility](https://github.com/dualeai/c2patxt/blob/main/docs/c2pa-compatibility.md) | Which clauses c2patxt implements, and which it leaves out |
| [deviations](https://github.com/dualeai/c2patxt/blob/main/docs/deviations.md) | How we read the specification where it is unclear |
| [open questions](https://github.com/dualeai/c2patxt/blob/main/docs/open-questions.md) | Questions the evidence leaves open |
| [upstream filing](https://github.com/dualeai/c2patxt/blob/main/docs/upstream-filing.md) | Four Annex A.8 ambiguities, drafted as issues for the C2PA specification (not yet filed) |
| [conformance vectors](https://github.com/dualeai/c2patxt/blob/main/tests/vectors/README.md) | A.8 wire-format records, CC0, for implementations in other languages |
| [robustness](https://github.com/dualeai/c2patxt/blob/main/docs/robustness.md) | What a marked document survives, measured, and how to reproduce the figures |
| [implementation scope](https://github.com/dualeai/c2patxt/blob/main/docs/release-scope.md) | What c2patxt includes and excludes |
| [security policy](https://github.com/dualeai/c2patxt/blob/main/SECURITY.md) | Security properties, release verification, and private reporting |
| [contributing](https://github.com/dualeai/c2patxt/blob/main/CONTRIBUTING.md) | Testing rules, wire-format rules, and how maintainers release |
| [test design](https://github.com/dualeai/c2patxt/blob/main/docs/mutation-audit.md) | Manual mutation method and test-layer rules |
| [benchmarks](https://github.com/dualeai/c2patxt/blob/main/docs/benchmarks.md) | What the CodSpeed benchmarks measure |
## Build and test from source

```console
$ git clone https://github.com/dualeai/c2patxt && cd c2patxt
$ make install
$ make test        # static checks + every test except the benchmarks
$ make lint        # ruff format, ruff check --fix, pyright strict, vulture
```

## Licence

Apache-2.0. See [LICENSE](https://github.com/dualeai/c2patxt/blob/main/LICENSE).
