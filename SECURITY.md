# Security policy

**Report a vulnerability privately, either way:**

- [`/security/advisories/new`](https://github.com/dualeai/c2patxt/security/advisories/new)
  — GitHub private vulnerability reporting, the preferred route.
- **Email `security@duale.ai`** if you would rather not use GitHub.

**Do not open a public issue for a suspected vulnerability.** The timeline below runs
from whichever channel you use.

## Response timeline

- **48 hours**: initial acknowledgment
- **7 days**: assessment and action plan
- **90 days**: target for fix and coordinated disclosure

We keep you informed of progress and credit reporters who want credit.

### Coordinated disclosure

Duale AI is not a CVE Numbering Authority (CNA). When a CVE is warranted, we request
one from GitHub, which is a CNA, through the repository's security advisory. Once
published, the advisory reaches downstream users as a Dependabot alert.

### Third-party dependencies

Report a vulnerability in `cryptography` to
[pyca/cryptography](https://github.com/pyca/cryptography). Tell us too if it affects
users of this package, so that we can pin or advise.

## Supported versions

The public API is unstable while the major version is 0. We release security fixes for
the latest `0.x` only.

## Scope

### In scope

- Failure to detect a mark that is present and valid (false negative).
- Reporting a mark as valid when the hash binding or claim signature does not verify
  (false positive), including any input that yields `Provenance.VALID` or
  `Provenance.TRUSTED` without a genuine, verifying signature.
- Memory or CPU exhaustion from adversarial input. The package parses untrusted text
  and binary structures, and we expect it to run on public, unauthenticated
  verification endpoints: unbounded allocation from an attacker-supplied length field
  is a vulnerability, not a performance bug.
- Information disclosure through exceptions, return values or timing that reveals more
  than the verdict and the manifest fields.
- Any network access, filesystem access, or subprocess execution performed by
  package-owned code. A caller-supplied `TrustEvaluator` is caller code; c2patxt does
  not provide it with a remote-fetching facility.

### Out of scope, by design

These are properties of the format, not defects. You need not report them.

- **Mark removal.** Publishing a detector publishes a remover. Even when insertion and
  detection share a secret, a computationally bounded attacker can erase a mark.

  **This is why `strip()` ships.** `AlreadyMarkedError.span` counts UTF-8 bytes, so
  slicing a Python `str` with it can leave selector code points behind on non-ASCII
  text. `strip()` removes every wrapper by its byte span. Held by
  `tests/test_embed.py::test_the_already_marked_span_is_enough_to_re_mark`.
- **Regeneration.** Any transform that reproduces the meaning and discards the bytes
  removes the mark. Paraphrase, retyping and truncation all defeat it.
- **Absence of a mark.** Most text is unmarked. A `Provenance.UNMARKED` result is not
  a security failure and carries no claim about the text's origin.
- **`signingCredential.untrusted` on a self-signed credential.** This package bundles
  no trust anchors. With none from the caller, a correct, intact, honestly-signed mark
  yields `Provenance.VALID` together with `signingCredential.untrusted`. That is the
  specified and expected outcome.

### Cryptographic threat model

C2PA 2.4's
[Security Considerations](https://spec.c2pa.org/specifications/specifications/2.4/security/Security_Considerations.html#_threat_and_attack_assumptions)
exclude attacks using quantum cryptanalysis. This package makes no post-quantum
security claim: generated claims use Ed25519, and every signature algorithm its
verifier accepts is classical. A longer digest (SHA-384 or SHA-512 instead of SHA-256)
does not change that: the claim signature and the X.509 credential chain stay
classical.

Keep these cases separate:

- Removing the wrapper yields `UNMARKED`; it is not a signature forgery.
- Changing covered text while the wrapper remains yields an invalid binding.
- Anyone can create a `VALID` but untrusted mark with their own key. `TRUSTED` also
  depends on certificate issuance and on the caller's anchors and evaluator, so trust
  can fail without a signature break.

## Security properties of this library

- **No package-owned network.** Package-owned verification performs no network I/O.
  Without `VerifyContext.now`, it reads the current clock; a custom evaluator is
  caller code and can add its own state or I/O. The tests run with `pytest-socket` and
  `--disable-socket`, so a socket operation on a tested path fails the build.
- **Silent public codec paths.** Package-owned embed and verification emit no log
  records, so they do not leak partial-match detail into a host application's logs.
  Held over real valid, invalid and absent inputs by
  `tests/test_package.py::test_public_codec_work_emits_no_log_records`.
- **Bounded Unicode normalization.** C2PA text binding requires NFC. Before that
  operation, the package enforces [UAX #15's 30-nonstarter Stream-Safe
  boundary](https://www.unicode.org/reports/tr15/#Stream_Safe_Text_Format) without
  changing the text by inserting CGJ. Public producer and verifier behavior at 30 and
  31 is held by `tests/test_normalization.py`. The policy remains while supported
  CPython patch releases can predate the linear-time fix in
  [CPython #149080](https://github.com/python/cpython/pull/149080).
- **No ambient configuration.** No environment scanning, no implicit credential store,
  no configuration file discovery. The caller supplies trust anchors explicitly.
  Held by `tests/test_trust.py::test_no_anchors_ship_by_default` and
  `tests/test_trust.py::test_the_environment_cannot_supply_anchors`.
- **One direct dependency in the base install.** `cryptography`. Check it yourself:

  ```console
  $ python -c "from importlib.metadata import requires; \
      print([r for r in requires('c2patxt') if 'extra ==' not in r])"
  ```

  The optional `[trust]` extra adds `pyhanko-certvalidator`, and through it Requests,
  only to keep the published install contract. c2patxt neither imports nor adapts it.
  Any future package-owned AIA, OCSP or CRL fetching will need an async verification
  API; evaluators that c2patxt provides for synchronous `verify()` will stay offline.
- **Licence.** Apache-2.0, including its express patent grant.
- **Supported Python.** 3.10 – 3.14, CPython.

## Supply chain

We publish to PyPI with Trusted Publishing (OIDC); no long-lived API token exists.
Releases from the current workflow carry PEP 740 attestations and SLSA build provenance
binding each artifact to its source commit, plus CycloneDX and SPDX SBOMs attached to
the GitHub release. Verify such a release yourself:

```bash
# artifact -> commit (SLSA provenance)
gh attestation verify ./c2patxt-<version>-py3-none-any.whl -R dualeai/c2patxt

# artifact -> publisher (PEP 740; no GitHub account required)
pypi-attestations verify pypi \
  --repository https://github.com/dualeai/c2patxt \
  https://files.pythonhosted.org/packages/.../c2patxt-<version>-py3-none-any.whl

# pin the whole tree by hash
uv export --frozen --no-emit-project -o requirements.txt
pip install --require-hashes -r requirements.txt
```

An attestation tells you *where* a package came from, not *whether* to trust it.
Neither `pip` nor `uv` checks attestations at install, so you run these steps yourself.

## Regulatory basis

We are an open-source **steward** under Article 24 of Regulation (EU) 2024/2847, the
Cyber Resilience Act, not a manufacturer. Article 14's reporting duties apply from
11 September 2026, and Article 24 from 11 December 2027.

This document is the Article 24(1) artefact for `c2patxt`. It does not speak for the
organisation that maintains the package, which has its own obligations.
