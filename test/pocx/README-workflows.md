# Product workflows: CI and CI-POCX

`CI` (`ci.yml`) tests original Bitcoin with `ENABLE_POCX=OFF`; `CI-POCX`
(`ci-pocx.yml`) tests Bitcoin PoCX with `ENABLE_POCX=ON`. Each is a thin
workflow whose single `product` job calls `ci-product.yml` with
`product: bitcoin` or `product: pocx`. `ci-product.yml` accepts `workflow_call`
only and is not independently triggered. The two products share no builds, tests
or artifacts, and keep independent concurrency groups and caches.

## Required scope

The upstream reference is Bitcoin Core revision
`9be056a8a72b624dae9623b2f7bded92c2a21c91`. CI reproduces its matrix and test
selections with no extra profiles. CI-POCX uses the same configurations with
reviewed adaptations, justified PoW exclusions and legitimate PoCX-only cases
inside those configurations. Test counts may differ; additional cases do not
justify new matrix combinations.

Both products run all four inherited fuzz variants (two Linux sanitizer
configurations, native macOS and native Windows). Bitcoin `OFF` keeps the
unchanged original fuzz recipe and sources. PoCX `ON` keeps the same platform,
compiler, sanitizer, corpus and runtime profile, substituting the reviewed PoCX
target source selection and strict runner (`ci_fuzz_run.py` in place of
`test/fuzz/test_runner.py`). See [README-fuzz.md](README-fuzz.md) for
target-level classifications.

`upstream-ci-matrix.json` holds the original Linux/macOS/VS matrix definitions.
`ci_matrix.py` verifies their pinned revision, canonical matrix digest and
per-recipe hashes before emitting the product matrices consumed by the `runners`
job; a changed matrix or recipe fails before any platform job is created.
`ci-matrix.json` records the authoritative per-product configuration (workflow,
`ENABLE_POCX` value and fuzz selection) and is not execution evidence. Each
emitted matrix is include-only and reproduces the exact original configuration
rows for both products.

## Job mapping

| Job/check | Product workflow destination |
| --- | --- |
| 14 original Linux/cross configurations | `ci-matrix`: all 14 in each product |
| Native macOS standard and fuzz | `macos-native-arm64` (`macos-15`): both in each product |
| Native Visual Studio standard and fuzz | `windows-native-dll` (`windows-2025-vs2026`): both in each product |
| Cross-built UCRT/MSVCRT producer and native consumer | `windows-cross` builds the selected product for both CRTs; `windows-native-test` (`windows-2022`) runs them natively |
| Ancestor compilation/tests | `test-each-commit`, original multi-commit PR condition |
| Runner selection and frozen revision | `runners` and `record-frozen-commit` meta jobs |
| Inherited lint and source/adaptation guards | `lint`; guards are steps inside this inherited job |

No `linux-core`, feature, optional-functional or extra sanitizer profiles are
added, and there is no supplemental schedule. There are no separate baseline,
source-review or scope-summary jobs; their useful checks and reporting run inside
the inherited jobs. No top-level PoCX tests workflow exists; PoCX-only unit and
functional coverage lives inside the corresponding `ON` jobs.

The original push/PR triggers and `SKIP_BRANCH_PUSH` policy are preserved, with
no extra scheduled or manual product profiles. Local diagnostic runners remain
available for focused development but add no coverage to the Actions matrix.

## Execution

Original environment scripts, POSIX recipes and Windows drivers are unchanged.
Runners select one product explicitly and preserve inherited features,
assertions and native-platform requirements; an invalid `CI_PRODUCT` fails.
macOS cross compilation does not establish native macOS runtime success, and
Windows payloads execute on Windows. Omitting `--product` selects the paired
local export that bundles both products together; the GitHub jobs always select
a single product.

Reports distinguish passes, failures, skips, configuration-disabled cases,
unverified cases and reviewed exclusions. Cancelled or unexecuted jobs are not
passing coverage. Source, adaptation and provenance guards check current hashes
without rewriting historical execution evidence or converting missing evidence
into passes.

The functional dispatcher follows each upstream job's BASE/EXTENDED selection,
reviewed exclusions and global transport flags. Case-specific v1/v2 variants
keep their actual effective transports, Format-11 proofs bind the expected
case/transport pairs, and identical pairs share a single execution. PoCX-only
cases use the inherited job's transport. RPC coverage evaluates the complete
inherited selection with the unchanged upstream evaluator rather than demanding
separate coverage from partial groups.

BCC tracing stays required under ASan, as upstream; other recipes keep their
original package selections and privilege limits. An `upstream-optional-skip`
requires a reviewed original recipe omission, an unchanged unconditional test
guard and an actually unavailable Python module, and still counts only as skipped
coverage: a missing required prerequisite, an unexpected skip or a failed process
stays red. Original ARM/previous-release BCC activation is corrected at its
source, without disabling compiled tracepoints or changing test assertions.

## Windows artifacts and diagnostics

Each CRT producer exports its selected product at `record-frozen-commit`'s exact
revision. Consumers require the matching product, source snapshot, configuration,
architecture, checksums and complete payload. Single-product bundles
(`pocx-windows-cross-product`) use the `windows-cross-pair` directory and
`pair.json` transport names; paired bundles (`pocx-windows-cross-pair`) add the
cross-product checks. Neither product needs the other's tests to pass to produce
or consume its own artifacts.

Reports and relocated functional views live outside the immutable binary
payloads. Collection gathers canonical short temporary result paths, raw case
logs and framework logs, without walking node databases, wallets or linked
directories. Build output streams to the job console while the identical raw log
bytes are retained. Collected diagnostics preserve failure status; collection
does not verify a pass.

Local export and verification:

```sh
python3 test/pocx/windows_artifacts.py --build BUILD --product pocx --output NEW_BUNDLE
python3 test/pocx/windows_artifacts.py --verify NEW_BUNDLE --product pocx
```

On Windows, run the exported artifacts natively with
`windows_artifact_ci.py --product pocx --artifacts NEW_BUNDLE --output NEW_REPORTS`;
use `bitcoin` for `OFF`. Never relabel artifacts with another product or
revision.

## Validation

`test_product_workflows.py` loads the three workflow files and asserts: exactly
two triggered workflows selecting independent products over a shared
`workflow_call` implementation; the nine expected jobs with no supplements and no
per-job time limits; the pinned upstream revision, matrix digest and matrix sizes
(14 Linux, 2 native macOS, 2 native Visual Studio); product isolation (a failed
Bitcoin run does not block PoCX); separate `OFF`/`ON` fuzz dispatch; and
rejection of mislabelled or tampered Windows artifacts, including producer and
consumer binding to the product and the frozen revision. The `lint` job runs
`check_drift.py`, `test_unit_matrix.py` and `test_fuzz_parity.py` before the full
inherited `ci/lint.py`. Local infrastructure checks are not hosted platform
execution evidence.
