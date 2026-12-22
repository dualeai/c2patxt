# Test design and mutation checks

Coverage shows that code ran, not that a test would fail if the code changed. Here,
mutation checks are a manual review tool. They are not a release gate, and no mutation
score is published.

## What a useful mutation must establish

A mutation is useful when it changes reachable behaviour and a test of the public or
owner-layer result fails. A surviving mutation is either a test gap or an equivalent
change: build an input that tells them apart before calling it a gap.

The suite follows the testing rules in [CONTRIBUTING.md](../CONTRIBUTING.md), and
these:

- **Test public claims at the public boundary.** A helper-level assertion does not
  prove that `embed`, `extract`, `verify`, `locate` or `strip` calls the helper on the
  right path.
- **Keep hostile inputs reachable.** A private state the parser cannot produce does not
  justify a production branch or a test. A hostile public input must still reach the
  rule it claims to exercise.
- **Translate attacker-input failures at public boundaries.** Malformed selector, CBOR,
  JUMBF, COSE and certificate bytes must become the documented verdict or package
  exception, not an unrelated dependency exception.

## Manual procedure

1. In a throwaway worktree, change one condition, constant, branch or call site.
2. State the behaviour that should change, and build the smallest input that reaches
   it.
3. Run the narrow owner-layer test, then `make test`.
4. Restore the source before you try another mutation.
5. If the mutation survives, add or rewrite one test at the correct layer that tells
   the two apart. Do not add a test that repeats the implementation.

A published mutation result must name the source commit, mutation set, commands,
killed and equivalent cases, and date. Without them it is a local diagnostic, not
evidence about a release.
