# Open questions

Questions the evidence does not settle. None of them gates a release.

## No status code exists for "the manifest store is not parseable JUMBF" — UNRESOLVED

A wrapper can have a correct header — magic, version 1, a `manifestLength` that
matches — and still carry bytes that are not a JUMBF superbox. We report
`manifest.text.corruptedWrapper`, which 15.12.1.3.2 defines for an "invalid version,
algorithm, or manifest length". None of those applies: the carrier is intact and the
payload is not.

No better code exists. `claim.missing`, `claim.cbor.invalid`, `assertion.cbor.invalid`
and `claim.multiple` all presume a store that parsed. `general.error` would tell a
reader less, and would be a wire-visible choice that no clause supports.

The exception message carries the diagnosis (`expected a jumb superbox, got …`).
`tests/test_negative.py::test_a_wrapper_whose_manifest_is_garbage_is_corrupt` asserts
both the message and the code.

Worth raising upstream: the status table has no code for a manifest store that fails
to parse, so each implementation will answer differently.

## Resolved

- **CAWG has no text-specific credential specification.** The Creator Assertions
  Working Group's index at `cawg.io` lists seven specifications, none for text
  (checked 2026-08-05).
- **`verify` does not check the signature first.** It checks assertions, the hard
  binding, then the claim signature; 15.1.2 allows any order. Checking the signature
  first would not protect the later checks, because anyone can sign a hostile manifest
  with a self-signed credential. Each check needs its own work bound instead, as
  `_assertion_digest` gives assertion hashing.
