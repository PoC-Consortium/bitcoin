# Functional parity with Bitcoin Core v31.1

The functional suite mirrors Bitcoin Core's functional tree against a single
pinned upstream revision and reaches full parity for every applicable case. Its
strategy has four parts: unchanged applicable tests are *reused* directly,
native-dependent tests are *adapted* in PoCX-owned copies, PoCX behaviour is
covered by *native* cases, and inapplicable PoW-only material is *excluded* with
a recorded reason. Coverage is preserved throughout: adaptations keep the
original assertions and meaningful preconditions and replace only what the
change of consensus makes inapplicable.

The pinned upstream revision is
`9be056a8a72b624dae9623b2f7bded92c2a21c91`. The full upstream functional tree —
the original runner, the framework and the test data — remains byte-identical to
upstream, and all recorded Bitcoin executables are unchanged. Adaptations and
native cases live in separate PoCX-owned files under `test/pocx/`; unchanged
applicable tests are referenced directly against the upstream tree.

## Selection model

The selection is declared in `manifest.json` and enumerated, with its arguments
and the upstream runner's own digest, in the `case_selection` block of
`upstream-functional-parity.json`:

| Category | Scripts | Source |
| --- | ---: | --- |
| reused unchanged | 98 | referenced directly against the upstream tree |
| adapted | 165 | PoCX-owned copies under `test/pocx/` |
| native | 25 | PoCX-only cases under `test/pocx/functional/` |
| excluded as PoW-only | 1 | `mining_mainnet.py` |

Two further subcases are excluded individually. Expanding the upstream
nontransport argument variants, the runner selects 296 cases, and each is
executed under both global transport modes. Skips never count as passes and the
excluded script and subcases never count as failures.

## Excluded as PoW-only

`mining_mainnet.py` consists entirely of Bitcoin nonce/nBits retarget vectors
over `data/mainnet_alt.json`. PoCX replaces the SHA256 proof-of-work algorithm
and the Bitcoin 2016-block retarget with storage-proof base-target adjustment,
so these exact vectors and expected fields are inapplicable; the script contains
no generic mining, GBT or block-validation assertions. The two excluded subcases
are the `interface_ipc_mining.py` nonce-only `submitSolution` path, which cannot
carry PoCX proof/key/signature fields, and the `tool_signet_miner.py` Bitcoin
PoW CLI generate path. Mixed mining, block validation, Signet and P2P cases
remain selected; native consensus difficulty and proof/forging are covered by
the native cases and the unit package.

## Profile and environment skips

The declared build/environment profile has 17 explicit optional-feature skips,
matching the unchanged Bitcoin baseline. These combinations remain unverified
and are never counted as passes. They comprise two unbuilt tools
(`bench_bitcoin`, `bitcoin-chainstate`), five USDT-tracepoint cases, five cases
needing older-release binaries, three cases needing Python ZMQ/capnp modules and
two cases needing specific routable host addresses. The exact per-case reason is
retained in `functional-profile-skips.json`, and the verifier accepts only those
named reasons under the required disabled build options.

## Coverage preserved

Adapters retain the original assertions and meaningful preconditions while
replacing native-dependent proof/header construction, address/reward fixtures,
timestamps, activation boundaries and pruning layouts. Full block-processing
reorgs, all SegWit and Taproot vectors, snapshots, pruning/redownload, policy and
wallet scenarios run without blanket exclusions. PoW-only portions within mixed
tests are explained individually in their parity reviews.

The sendheaders adapter preserves the upstream block-reorg thresholds,
outstanding-download limits, null-locator handling and unconnecting-header
checks. Native equal-height forks have matching proof, difficulty and time
histories. Pruning synchronizes each stale block before advancing native clocks,
preserving every stale block across each round and the later pruned-redownload
precondition under load.

Signet retains the accepted signed blocks, the matching 2-of-2 rejection and the
exact default and custom challenge-configuration checks. Native headers require
new BIP325 signatures, so controlled keys replace the inaccessible upstream
signers while extra nodes retain the default challenge checks; real storage
proofs are checked against the pinned Rust reference. The miner adapter preserves
wallet signing, PSBT and all trivial and nontrivial commitment assertions using
the unchanged upstream BIP325 helpers. Bitcoin 80-byte-header CLI assembly and
SHA256 nonce grinding are inapplicable and are replaced by native proof
construction.

The 18 wrapper assignment/mining scenarios and their shared setup helper are
mapped to their native functional replacements in `scenario-parity.json`.
Connected generation previews allow legitimate transaction relay while retaining
the empty-body, parent, height, proof and clock checks, and quiet constructors
still assert exact mempool preservation. A deterministic native regression
injects a real transaction during preview and verifies inclusion by the actual
mining call. The runner serializes the unchanged IPv4 bind test's fixed ports
across transport copies with a real-socket infrastructure regression. Neither fix
changes upstream files.

## Production fixes

Functional coverage exposed and fixed seven real production gaps: RPC conversion
metadata, early-height scheduler coinbases, native bootstrap linearization,
mining-info warnings, native regtest height-299 snapshot commitments, generic
native mining-info metrics and uninitialized Signet difficulty calibration.
Snapshot commitments were independently reconstructed from raw blocks and all
snapshot bytes, and Bitcoin chainparams preprocessing remains byte-identical
after the native fixes.

## Drift gate

`check_drift.py` fails for any unclassified test or any change to a reviewed
upstream source dependency, enforcing byte-identity to the pinned revision. It
checks reviewed source inputs only and never updates the reviewed hashes, so
inventory generation cannot silently approve source drift. It is the gate to run
when rebasing onto a new upstream revision: it reports exactly which inputs
changed and must be re-reviewed.

## Reproduce

```sh
python3 test/pocx/verify_functional.py --build-dir build-pocx \
  --jobs 8 --timeout 2400 --transport matrix
```

The `--build-dir` argument names your own build directory; `build-pocx` is only
an example. This runs the complete selection and verifies all identities, current
sources, resources, binaries/configuration and external dependencies. It accepts
only the exact named optional-feature skip reasons in
`functional-profile-skips.json`, with the required disabled build options.
Unexpected skips, failures, incomplete matrices and stale inputs fail. Skips
retain their status and never count as passes. The 2400-second timeout
accommodates the original 40-iteration database-crash test.

The low-level `test_runner.py` remains strict and exits nonzero for any skip. For
a focused individual case, run it directly with a filename or `--case`. Transport
flags set the upstream default; explicit mixed-peer and downgrade scenarios retain
their original behaviour.

The owned runner retains logs, wallets, configuration and fixtures. After each
passed case exits and its owned processes are cleaned up, it removes only the
direct `node[0-9]+/regtest/{blocks,chainstate,indexes}` database directories and
records their paths in the case result; directory links are never traversed.
Failed and skipped cases retain their databases. A storage-cleanup error retains
the terminal test outcome but fails both the runner and profile verification.
This bounds scratch storage during a full matrix without changing test execution.
