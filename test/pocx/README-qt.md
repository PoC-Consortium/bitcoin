# Qt baseline and PoCX ownership

This fork keeps the upstream Bitcoin Core v31.1 Qt GUI test suite
(`9be056a8a72b624dae9623b2f7bded92c2a21c91`) intact and adds PoCX behavior only
through separately owned sources. With `ENABLE_POCX=OFF` the fork builds and runs
the original suite unchanged; with `ENABLE_POCX=ON` it additionally selects the
owned RPC, wallet and runner sources plus a native URI source, and the two
profiles are at parity.

All 15 original Qt C++ source/header files match upstream byte-for-byte, so the
`ENABLE_POCX=OFF` profile exercises the stock GUI tests. PoCX expectations and
additions live exclusively in `src/pocx/test/qt/` and are compiled only in a PoCX
build.

The reference profile is Linux, Qt 6, Release, with GUI, GUI tests, wallet and IPC
enabled; kernel API, fuzz and USDT disabled. This baseline does not establish
coverage on macOS, Windows, other Qt versions or wallet-disabled builds.

## Counts

`qt-baseline.json` pins **9 test methods across 6 classes** from upstream. A PoCX
build runs those nine plus one separately registered native URI case in a seventh
class. `initTestCase`/`cleanupTestCase` lifecycle records (12 across the six
original classes) and the application test's GUI/console callbacks and options
setup hook are not additional cases and are counted separately.

| Category | Count | Result |
| --- | ---: | --- |
| Original Bitcoin cases with PoCX OFF | 9 | All green |
| Original cases reused unchanged under PoCX | 7 | All green |
| Original cases with adapted expectations under PoCX | 2 | All green |
| Original cases failing under PoCX | 0 | |
| Disabled cases needing a PoCX fix | 0 | |
| Cases excluded as inapplicable under PoCX | 0 | |
| Original cases unverified, inactive or missing | 0 | |
| Separately registered PoCX-only cases | 1 | Green |
| Assertions in that native URI case | 9 | All green |

## Case review

| Original case | PoCX behavior | Result in both configurations |
| --- | --- | --- |
| `AppTests::appTests` | Reused unchanged, including GUI/console callbacks | PASS |
| `OptionTests::migrateSettings` | Reused unchanged | PASS |
| `OptionTests::integerGetArgBug` | Reused unchanged | PASS |
| `OptionTests::parametersInteraction` | Reused unchanged | PASS |
| `OptionTests::extractFilter` | Reused unchanged | PASS |
| `AddressBookTests::addressBookTests` | Reused unchanged | PASS |
| `URITests::uriTests` | Reused unchanged | PASS |
| `RPCNestedTests::rpcNestedTests` | Owned copy expects PoCX genesis transaction ID | PASS |
| `WalletTests::walletTests` | Owned copy expects `btcx:` payment links | PASS |

`PoCXURITests::nativePaymentURIs` is the seventh class's single case. It preserves
exactly the nine native assertions that were previously inline: native parsing and
fields, uppercase scheme acceptance, rejection of `pocx:`, and native output
formatting. Relocating them into a dedicated case removed or weakened no assertion.

## Ownership and guards

Because all 15 original Qt C++ source/header files are byte-identical to upstream,
there are no inline PoCX adaptations. `src/qt/test/CMakeLists.txt` performs
conditional source selection: `if(ENABLE_POCX)` it includes
`src/pocx/test/qt/sources.cmake`, which selects the owned RPC, wallet and runner
sources plus the native URI source/header. The owned runner
(`src/pocx/test/qt/test_main.cpp`) adds one native registration while retaining
every original class registration and lifecycle step. The original URI source is
reused directly in both builds.

The native sources use AUTOMOC's default include paths because original and owned
headers live in different directories; the non-PoCX build keeps its upstream MOC
option. The owned RPC and wallet copies differ from upstream only in their fixed
expectations: `rpcnestedtests.cpp` expects the PoCX mainnet genesis transaction ID,
and `wallettests.cpp` expects `btcx:` rather than `bitcoin:` payment links. Every
other line and assertion matches upstream.

`qt-parity.json` records the reviewed native source hashes and the reason each one
differs from upstream. `python3 test/pocx/qt_parity.py --check` guards the fixed
original case/source baseline (`qt-baseline.json`), the original source contents,
the owned source inventory, and the reviewed adaptations and build selection,
without executing Qt. It fails if the pinned baseline, the 9-case count, the set of
15 original source files, the owned inventory, or any reviewed file hash changes.

## Reproduce

Install the normal Linux build prerequisites plus Qt 6 development packages, Qt
tools and libqrencode (see `doc/build-unix.md` and `doc/dependencies.md`). Run the
standalone source guard, then build and run both profiles:

```sh
python3 test/pocx/qt_parity.py --check
for qt_mode in OFF ON; do
  qt_build="build-qt-${qt_mode}"
  cmake -S . -B "$qt_build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DENABLE_POCX="$qt_mode" -DBUILD_GUI=ON -DBUILD_GUI_TESTS=ON \
    -DBUILD_TESTS=ON -DENABLE_WALLET=ON -DENABLE_IPC=ON \
    -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DBUILD_KERNEL_LIB=OFF \
    -DWITH_ZMQ=OFF -DWITH_USDT=OFF
  cmake --build "$qt_build" --target test_bitcoin-qt -j 3
  mkdir -p "$qt_build/xdg-config"
  qt_tmp=$(mktemp -d -t qt-tests.XXXXXXXX)
  TMPDIR="$qt_tmp" XDG_CONFIG_HOME="$PWD/$qt_build/xdg-config" \
    QT_QPA_PLATFORM=minimal ctest --test-dir "$qt_build/src/qt/test" \
      -R '^test_bitcoin-qt$' --verbose --timeout 180 --no-tests=error
  rmdir "$qt_tmp"
done
```

CTest registers one executable in each profile. Inspect its verbose method-level
results to confirm the nine original methods with PoCX OFF and those same nine plus
`PoCXURITests::nativePaymentURIs` with PoCX ON. Use build-local Qt configuration
and a short temporary path as above to keep tests isolated from normal wallet
settings and to respect Unix socket path limits.
