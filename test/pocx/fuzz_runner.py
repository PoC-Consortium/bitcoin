#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin PoCX developers
# Distributed under the MIT software license; see COPYING.
"""Run upstream's fuzz test runner with the PoCX seed inputs added to the corpus.

overlay.py installs this file as <build>/test/fuzz/test_runner.py. It takes the
same arguments as test/fuzz/test_runner.py and runs that file unchanged. Before
the targets run once over the corpus, the PoCX seeds for the selected targets
are written into the corpus directory as files named pocx-<sha256>.
"""
import configparser
import hashlib
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

NATIVE_TARGETS = ('pocx_assignment_opcodes', 'pocx_assignment_state', 'pocx_signature', 'pocx_proof_parameters',
                  'pocx_shabal', 'pocx_shabal_sse2', 'pocx_shabal_avx2', 'pocx_difficulty', 'pocx_time_bending',
                  'pocx_compression_bounds', 'pocx_headers_sync_configuration')
GENERATORS = ('generate_corpus.py', 'generate_index_corpus.py', 'generate_network_corpus.py')


def native_seeds(target):
    rng = random.Random(20261019)
    seeds = [b'', bytes(256), bytes([255]) * 256, bytes(range(256)), rng.randbytes(1024), rng.randbytes(4096)]
    if target == 'pocx_proof_parameters':
        for selector in range(8):
            for compression in (0, 1, 2, 7, 8, (1 << 32) - 1):
                # Reader's front-byte controls: selector, compression, target,
                # height, nonce, quality, gensig, account and seed.
                data = bytes([selector]) + struct.pack('<IQQQQ', compression, 1000, 1, 0, 0)
                seeds.append(data + bytes(range(32)) + bytes(range(20)) + bytes(32))
        seeds.append(bytes(121) + b'0123456789abcdef' * 4)
        seeds.append(bytes(121) + b'z' * 64)
    if target == 'pocx_assignment_state':
        # Add, revoke, flush, undo, remove, restore and cold-DB round trips.
        seeds.append(b''.join(bytes([op, 0, 30, 1]) for op in (0, 1, 5, 3, 6, 2, 3, 4, 7)))
    if target == 'pocx_assignment_opcodes':
        seeds.append(b'\x6a\x2cPOCX' + bytes(range(40)))
        seeds.append(b'\x6a\x18XCOP' + bytes(range(20)))
    return seeds


def rpc_seeds():
    # ConsumeTime takes four control bytes from the tail. The RPC command and a
    # scalar argument are consumed from the front; backslash plus a
    # non-backslash byte delimits each string.
    address = b'bcrt1qjqmxmkpmxt80xz4y3746zgt0q3u3ferr34acd5'
    return [b'get_mining_info\\X' + bytes(4),
            b'get_assignment\\X' + address + b'\\X\x00\x00\x01\x01' + bytes(4)]


def add_seeds(source_dir, corpus, targets):
    """Write the PoCX seeds of the given targets into corpus/<target>/."""
    with tempfile.TemporaryDirectory() as generated:
        for name in GENERATORS:
            subprocess.run([sys.executable, str(source_dir / 'test/pocx/fuzz' / name), '--output', generated],
                           check=True, stdout=subprocess.DEVNULL)
        for target in targets:
            seeds = []
            supplemental = Path(generated) / 'corpus' / target
            if supplemental.is_dir():
                seeds += [path.read_bytes() for path in sorted(supplemental.iterdir())]
            if target in NATIVE_TARGETS:
                seeds += native_seeds(target)
            if target == 'rpc':
                seeds += rpc_seeds()
            if seeds:
                directory = Path(corpus) / target
                directory.mkdir(parents=True, exist_ok=True)
                for data in seeds:
                    (directory / ('pocx-' + hashlib.sha256(data).hexdigest())).write_bytes(data)


def main():
    config = configparser.ConfigParser()
    with open(Path(__file__).parent / '..' / 'config.ini', encoding='utf8') as config_file:
        config.read_file(config_file)
    source_dir = Path(config['environment']['SRCDIR'])
    runner = source_dir / 'test/fuzz/test_runner.py'
    # Load upstream's runner as if it were this file: it finds config.ini next to itself.
    upstream = {'__name__': 'upstream_fuzz_test_runner', '__file__': __file__}
    exec(compile(runner.read_text(encoding='utf8'), str(runner), 'exec'), upstream)
    run_once = upstream['run_once']

    def run_once_with_seeds(*, corpus, test_list, **kwargs):
        add_seeds(source_dir, corpus, test_list)
        return run_once(corpus=corpus, test_list=test_list, **kwargs)
    upstream['run_once'] = run_once_with_seeds
    upstream['main']()


if __name__ == '__main__':
    main()
