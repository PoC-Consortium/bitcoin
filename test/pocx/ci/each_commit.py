#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin PoCX developers
# Distributed under the MIT software license; see COPYING.
"""CI hook of the 'test ancestor commits' job, in place of .github/ci-test-each-commit-exec.py.

Runs that unchanged upstream recipe for the product selected by CI_PRODUCT;
ENABLE_POCX is the only difference.
"""
import importlib.util
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def main():
    product = os.environ.get('CI_PRODUCT', 'pocx')
    spec = importlib.util.spec_from_file_location('upstream_each_commit', ROOT / '.github/ci-test-each-commit-exec.py')
    upstream = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upstream)
    run = upstream.run

    def run_with_product(cmd, **kwargs):
        if product == 'bitcoin' and cmd[:2] == ['cmake', '-B']:
            cmd = [*cmd, '-DENABLE_POCX=OFF']
        return run(cmd, **kwargs)
    upstream.run = run_with_product
    upstream.main()


if __name__ == '__main__':
    main()
