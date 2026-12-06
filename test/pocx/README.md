# PoCX tests

With `ENABLE_POCX=OFF` the build and its tests are upstream Bitcoin Core's,
unchanged. With `ENABLE_POCX=ON` (the default) the same upstream runners run the
PoCX selection: `ctest`, `build/test/functional/test_runner.py` and
`build/test/fuzz/test_runner.py` are used exactly as upstream documents them.

## Where the tests are

| Kind | Selection | Source |
| --- | --- | --- |
| Unit | `src/pocx/test/sources.cmake` | upstream `src/test`, adapted copies in `src/pocx/test/adapted`, native `src/pocx/test/pocx_*_tests.cpp` |
| Qt, kernel | `src/pocx/test/qt`, `src/pocx/test/kernel` | upstream sources plus PoCX replacements |
| Functional | `test/pocx/manifest.json` | upstream `test/functional`, adapted and native tests in `test/pocx/functional`, framework replacements in `test/pocx/framework` |
| Fuzz | `src/pocx/test/fuzz/sources.cmake` | upstream `src/test/fuzz`, adapted copies and native targets in `src/pocx/test/fuzz` |

## How the upstream runners get the PoCX selection

- **Unit:** `src/CMakeLists.txt` adds `src/pocx/test` in place of `src/test`.
  Every Boost suite of `test_pocx` is registered as a CTest test.
- **Functional and fuzz:** `test/CMakeLists.txt` runs `test/pocx/overlay.py`
  at configure time. It copies upstream's `test/functional` into the build tree,
  lays the files named in `manifest.json` over it, and lists the native tests in
  the copied `test_runner.py`. It fails if an upstream test is neither reused,
  adapted nor excluded in `manifest.json`. It also installs
  `test/pocx/fuzz_runner.py` as the build tree's fuzz runner; that file adds the
  PoCX seed inputs to the corpus and then runs upstream's fuzz runner.

Tests are copied into the build tree. After editing a functional test, re-run
`cmake` or `python3 test/pocx/overlay.py <build>/test`.

## CI

`.github/workflows/ci.yml` is upstream's workflow. Run directly it tests
`ENABLE_POCX=OFF`; `ci-pocx.yml` calls it with `product: pocx`. The scripts in
`test/pocx/ci` are the only hooks: they run upstream's recipes and add the
configure option that selects the product.

## Upstream tests that PoCX does not run

These exercise Bitcoin's proof of work, which PoCX replaces. Native PoCX tests
cover proof validation and difficulty adjustment in their place.

- **Unit, `pow_tests`:** `CheckProofOfWork_test_biger_hash_than_target`,
  `CheckProofOfWork_test_negative_target`, `CheckProofOfWork_test_overflow_target`,
  `CheckProofOfWork_test_too_easy_target`, `CheckProofOfWork_test_zero_target`,
  `get_next_work`, `get_next_work_lower_limit_actual`, `get_next_work_pow_limit`,
  `get_next_work_upper_limit_actual`, and `ChainParams_TESTNET4_sanity` (Bitcoin's
  Testnet4 is compiled out).
- **Functional:** `mining_mainnet.py`; inside adapted tests, the nonce-only
  `submitSolution` path of `interface_ipc_mining.py` and the proof-of-work CLI
  path of `tool_signet_miner.py`. The reasons are recorded in `manifest.json`.
- **Fuzz:** the `pow` and `pow_transition` targets.

## Tools

- `adapt_*_vectors.py` regenerate the adapted address, BIP324 and block filter
  test vectors from upstream's; run them after an upstream update.
- `vectors/` and `kernel/` hold the generators and independent reference checks
  for the real-proof vectors and the kernel test fixtures.
- `fuzz/` generates the PoCX seed inputs used by `fuzz_runner.py`.
