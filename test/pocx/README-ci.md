# Bitcoin and PoCX CI

`CI` tests original Bitcoin (`ENABLE_POCX=OFF`). `CI-POCX` independently tests
Bitcoin PoCX (`ENABLE_POCX=ON`). Both call `.github/workflows/ci-product.yml`
and use the matrix from the pinned upstream Bitcoin Core revision
`9be056a8a72b624dae9623b2f7bded92c2a21c91`. The two products share no builds,
tests or artifacts; their test selections reach parity independently.

This is the entry point for the PoCX test strategy. The sibling READMEs cover
each area in detail:

- [README-workflows.md](README-workflows.md) — matrix selection, required
  features, platform execution and immutable Windows artifact rules;
- [README-functional.md](README-functional.md) — functional dispatch and cases;
- [README-unit.md](README-unit.md) — unit parity and matrix;
- [README-kernel.md](README-kernel.md) — kernel fixtures and parity;
- [README-qt.md](README-qt.md) — Qt parity;
- [README-fuzz.md](README-fuzz.md) — fuzz ownership, exclusions and local
  reproduction.

## Scope

Both products select the inherited 14 Linux, two macOS and two native Visual
Studio configurations, plus the inherited Windows cross-build and
native-consumer jobs. Each product runs the four fuzz configurations against its
own sources and runner. Native PoCX additions extend cases within those jobs;
they introduce no additional platform combinations. Test counts differ between
products, but additional cases never justify new matrix rows.

## Reporting conventions

Reports classify each selected test as exactly one of:

- passed: the selected test executed successfully;
- failed: a test or required prerequisite failed;
- configuration-disabled: a required feature is explicitly absent in that job;
- upstream-optional-skip: the inherited recipe omits an optional dependency;
- unverified/incomplete: execution or sufficient evidence is missing, including
  cancellation and timeout;
- reviewed exclusion: a specific replaced PoW behavior is inapplicable.

Cancelled or unexecuted jobs are not passing coverage, and a reviewed exclusion
is not an executed pass.

`manifest.json` declares functional selections, whole-test exclusions and
separately reviewed subcase exclusions; the reviewed subcase exclusions do not
count as executed passes. Unit exclusions and additions are in `unit-parity.json`.
Kernel and Qt have corresponding parity records (`kernel-parity.json`,
`qt-parity.json`).

## Local validation

Rerun affected cases from the existing build directories first; repeating
unchanged Bitcoin baselines is unnecessary unless a change could affect them.
For example:

```sh
python3 test/pocx/check_drift.py
python3 test/pocx/unit_parity.py --check
python3 test/pocx/test_unit_matrix.py
python3 test/pocx/test_runner.py --build-dir build-pocx --transport matrix feature_pocx_consensus.py
```

Both workflows' lint job runs `test_unit_matrix.py` and `test_fuzz_parity.py`.
Their inventories derive from named baseline and reviewed PoCX records, so adding
native tests does not leave duplicated totals stale.

For full framework verification when warranted:

```sh
python3 test/pocx/run_unit.py --build-dir build-pocx --all
python3 test/pocx/run_qt.py --build-dir build-pocx --output-dir build-pocx/qt-review
python3 test/pocx/run_kernel.py --build-dir build-pocx --output-dir build-pocx/kernel-review
```

`ci.py`, `windows_ci.py` and `windows_artifact_ci.py` are the platform entry
points. Product selection comes from `CI_PRODUCT=bitcoin` or `CI_PRODUCT=pocx`.
A plan or syntax check is not runtime verification. Windows and macOS require
native execution; cross-compilation alone does not satisfy those conditions.
Platform execution and Windows artifact rules, including the native-platform
prerequisites, are described in [README-workflows.md](README-workflows.md).

## Source records and the drift gate

`coverage.json` is a source inventory, not a saved pass/fail scoreboard.
`baseline-inventory.json` supplies its original source list. Parity records bind
reviewed source hashes, assertions, fixture provenance and case membership. These
records are committed; raw logs, generated execution snapshots and binaries are
not. The drift gate never approves changed source hashes automatically, so a
source or recipe change must be reviewed rather than silently absorbed.

`update_inventory.py` writes a compact source-only inventory when no execution
inputs are supplied. Runtime-enriched exports require an explicit output other
than the committed inventory:

```sh
python3 test/pocx/update_inventory.py --wrapper /path/to/wrapper --output /tmp/source-inventory.json
python3 test/pocx/update_inventory.py --wrapper /path/to/wrapper --functional-results build-pocx/pocx-results-EXAMPLE/results.json --output /tmp/execution-inventory.json
```

Collected evidence belongs in local build/output directories or workflow
artifacts. For failure diagnosis, retain the matching revision, build options,
raw case logs and source/binary provenance. The inherited functional dispatcher
prints case names, statuses, durations and reviewed exclusions to the job log.
