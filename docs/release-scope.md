# Implementation scope

## Included

The package implements the C2PA 2.4 Annex A.8 text carrier and the validation needed
to produce, locate, extract and verify its manifests. The clause-by-clause boundary is
in [c2pa-compatibility.md](c2pa-compatibility.md); choices where clauses conflict or
leave a gap are in [deviations.md](deviations.md).

The public result distinguishes an intact but untrusted credential (`VALID`) from one
approved by the caller's `TrustEvaluator` (`TRUSTED`).

## Excluded

- A bundled trust-root distribution or a package-owned RFC 5280 validation backend.
- Package-owned remote certificate, revocation or timestamp retrieval.
- Media carriers other than Annex A.8 text.
- Peer-implementation compatibility tests. Conformance tests use the C2PA and cited
  RFC requirements directly.

Open specification questions are in [open-questions.md](open-questions.md); CPU and
memory measurements are in the CodSpeed suite described in [benchmarks.md](benchmarks.md).
