# Legacy producer fixture

`v0.1.2-manifest-store.b64` holds, in base64, the manifest store that c2patxt emitted
at release tag `v0.1.2` (commit `7a87f2ffc7004800647858708470c9767dd4091e`). A manifest
store is the container that holds the manifest; a mark carries it after its header, and
`extract` returns it as a `ManifestStore`. The fixture checks c2patxt against its own
earlier output, not against other implementations.

`tests/test_vector_file.py::test_the_previous_major_wire_still_verifies` uses it to
check one rule: text marked by c2patxt v0.1.2 keeps verifying as `VALID`. The test
rebuilds the mark from the store with the A.8 byte-to-selector formula written out in
the test file, checks the SHA-256 of the whole UTF-8 document, and never calls today's
`embed`. Verified at 2026-06-01T12:00Z, the document must be `VALID` with
`signingCredential.untrusted`.

## How it was made

In a detached worktree at the tag, we passed these inputs to the public `embed()`:

- text `Hello world.`;
- Ed25519 private bytes `00 01 ... 1f` and the deterministic certificate from that
  tag's `tests.conftest.build_certificate`;
- manifest UUID `00000000-0000-4000-8000-000000000001`;
- instance ID `xmp:iid:00000000-0000-4000-8000-000000000002`;
- UTC time `2026-06-01T12:00:00Z`;
- that tag's `tests.conftest.DISCLOSURE`.

We passed the result to `extract()` and encoded the returned store's `raw` bytes with
`base64.encodebytes`, which wraps lines at 76 characters. Regenerate the file and the
test's digest only from the tag: today's `embed` writes different bytes, and the test
exists to read the old ones.
