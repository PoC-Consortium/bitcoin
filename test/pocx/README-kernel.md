# Kernel API baseline and PoCX parity

The PoCX kernel API test suite is at parity with the upstream Bitcoin Core
kernel Boost suite. Parity is held by two profiles built from the same pinned
upstream revision `9be056a8a72b624dae9623b2f7bded92c2a21c91` (Bitcoin Core
v31.1): a baseline with `ENABLE_POCX=OFF` and the native PoCX build with
`ENABLE_POCX=ON`. Both use a Linux Release profile with the kernel
library/tests enabled, wallet/IPC/tests enabled, and GUI/fuzz/USDT disabled.

## Upstream baseline

`kernel-baseline.json` fixes the inventory: **16 original Boost kernel API test
cases**, run by a single CTest wrapper executable. With PoCX disabled, the
original kernel test sources — `src/test/kernel/test_kernel.cpp`,
`block_data.h` and `CMakeLists.txt` — match the pinned upstream revision
byte-for-byte (SHA256 recorded in `kernel-baseline.json`), and no PoCX source or
`ENABLE_POCX` definition enters the kernel test/library compile graph. The
baseline passes all 16 cases with zero failures, skips, inactive cases, expected
failures or missing cases, and the runtime case list matches the independently
extracted upstream list exactly.

The cases cover transactions, inputs/outputs, scripts and script verification;
logging and context setup; block headers, blocks and hashes; and chain managers,
block-tree entries, mainnet/regtest fixtures, in-memory state and persistence.

### Reproduce

```sh
cmake -S . -B build-kernel-bitcoin-baseline -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DENABLE_POCX=OFF \
  -DBUILD_KERNEL_LIB=ON -DBUILD_KERNEL_TEST=ON -DBUILD_TESTS=ON \
  -DENABLE_WALLET=ON -DENABLE_IPC=ON -DBUILD_GUI=OFF \
  -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DWITH_ZMQ=OFF -DWITH_USDT=OFF
cmake --build build-kernel-bitcoin-baseline --target test_kernel -j 3
ctest --test-dir build-kernel-bitcoin-baseline/src/test/kernel \
  -R '^test_kernel$' --verbose --timeout 180 --no-tests=error
```

The audit path additionally enables Boost's detailed XML report and checks its
exact 16-case membership, results and assertion counts against the baseline
inventory. The same check runs through the strict runner with
`run_kernel.py --bitcoin` and `kernel_parity.py --bitcoin`.

## PoCX adaptation

With `ENABLE_POCX=ON` the build selects a PoCX-owned copy of the kernel test
translation unit, `src/pocx/test/kernel/test_kernel.cpp`; the original
`src/test/kernel` sources remain unchanged for Bitcoin builds, so there is no
inline PoCX edit in upstream test sources. The owned copy retains all 16
upstream case names, run by one CTest wrapper, and passes with zero failures,
skips, missing cases, expected failures or exclusions.

`kernel-parity.json` records every case and its ownership; `kernel/parity.json`
explains the individual adaptations. Of the 16 cases, ten keep their original
case logic and six adapt fixtures or checks: `btck_block`,
`btck_block_header_tests`, `btck_block_tree_entry_tests`,
`btck_chainman_in_memory_tests`, `btck_chainman_mainnet_tests` and
`btck_chainman_regtest_tests`. Because all 16 cases are compiled from the single
owned copy, unchanged case logic does not mean direct reuse of the original
file: direct original-source reuse is zero. The original translation unit mixes
generic and block/chain cases with shared helpers and fixtures.

Bitcoin proof-of-work fixtures are replaced with real signed PoCX proof blocks:
one mainnet block and a 206-block regtest chain, built from actual plot proofs,
compact block signatures and valid coinbase/witness transactions. Header and
accessor expectations follow the PoCX layout and existing C API, including the
zero legacy `Bits()` and `Nonce()` accessor contract. All original check sites
are retained with native expected values; added checks reject every truncated
native header, require successful `ProcessBlock` acceptance and validate lookup
reads. The transaction lookup helper memoizes per-height block reads on this
fixed chain to avoid repeating proof validation; explicit full-chain disk reads,
validation/undo/script/UTXO assertions and post-file-deletion rejection checks
remain uncached. Assertion totals alone do not establish parity.

The fixture bytes are a frozen, independently verified snapshot. Python checks
every proof's chain context and renders the expected header deterministically
(all 207 proofs across the mainnet block and regtest chain), and the JSON must
match the SHA256 in `kernel/provenance.json` before rendering. An independent
read-only Rust reference regenerates the scalar proof data and cross-checks the
public optimized API. See [kernel/README.md](kernel/README.md) for the fixture
and reference verification procedure.

### Reproduce the native package

```sh
cmake -S . -B build-ci-pocx-kernel -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DENABLE_POCX=ON \
  -DBUILD_KERNEL_LIB=ON -DBUILD_KERNEL_TEST=ON -DBUILD_TESTS=ON \
  -DENABLE_WALLET=ON -DENABLE_IPC=ON -DBUILD_GUI=OFF \
  -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DWITH_ZMQ=OFF -DWITH_USDT=OFF
python3 test/pocx/run_kernel.py --build-dir build-ci-pocx-kernel \
  --output-dir kernel-package-out --jobs 3
python3 test/pocx/kernel_parity.py --check
python3 test/pocx/kernel_parity.py --build-dir build-ci-pocx-kernel \
  --results kernel-package-out/verification.json
python3 test/pocx/test_kernel_infrastructure.py build-ci-pocx-kernel \
  kernel-package-out/verification.json -v
```

## Guards

`run_kernel.py` rebuilds the target, clears inherited Boost controls, records
binary/configuration/source hashes and checks both the CTest and Boost XML
reports; it allows 900 seconds for the real-proof API workload. `kernel_parity.py`
rejects changed sources, missing cases, skips, failures and stale evidence:
`--check` validates the committed records, and the build/results form verifies a
run. `test_kernel_infrastructure.py` runs eight checks that exercise those
failure paths and fixture rejection. Together these establish parity with the
original kernel API suite for this profile.
