# Benchmarks

`tests/benchmarks/` holds a CodSpeed suite run by `make test-bench` and by
`.github/workflows/codspeed.yml` on pushes to `main` and `develop` and on pull requests
against both branches. `pytest-codspeed` simulation mode measures CPU work independent
of hardware; memory mode records allocation drift.

**A benchmark does not replace a functional test.** Each case checks a public semantic
precondition so a broken path cannot look faster. It sets no CPU, memory or private
call-count threshold; CodSpeed owns those comparisons. The division is:

| Held by CodSpeed | Held by assertions in `tests/` |
| --- | --- |
| Comparative CPU and memory drift | Results, specification bounds, and termination |

Why the split: a pull request's CodSpeed alert compares against the latest measured
commit on its base branch, so an accepted slowdown becomes the new baseline once it
lands. The 10% regression threshold on the
[public dashboard](https://codspeed.io/dualeai/c2patxt) lives outside this repository,
where no source change can review it. So a correctness claim belongs in an assertion,
not in a benchmark.

Functional tests do not assert elapsed time, allocation ratios, instruction counts or
private call counts. They keep input-size limits and finite-search failures because
those are correctness and availability rules, not measurements.

## Two local traps

**A local `--codspeed` run is not the CI measurement.** CI runs
`mode: simulation,memory` through CodSpeed; locally the plugin falls back to wall time.
Use local runs for diagnosis only.

**Keep benchmark ids stable.** CodSpeed compares measurements by benchmark identity;
rename an id only when the measured operation or input meaning changes.
