#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin PoCX developers
# Distributed under the MIT software license; see COPYING.
"""CI hook of the Windows jobs.

Runs one step of the unchanged upstream drivers (.github/ci-windows.py and
.github/ci-windows-cross.py) for the product selected by CI_PRODUCT. Only the
steps that differ between the products are routed through this file.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[3]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def native_generate(product, ci_type):
    driver = load('.github/ci-windows.py', 'upstream_windows')
    if product == 'bitcoin':
        driver.GENERATE_OPTIONS[ci_type].append('-DENABLE_POCX=OFF')
    # Temporary, remove once upstream has the fix: CMake 4.5 on the Windows runners fails
    # upstream's -Werror=dev on upstream's own files (bitcoin/bitcoin#36913, not in v31.3).
    driver.GENERATE_OPTIONS[ci_type].append('-Wno-error=non-target-directive')
    driver.generate(ci_type)


def cross(product, step):
    """Test the cross-built executables, which were downloaded into the source checkout."""
    driver = load('.github/ci-windows-cross.py', 'upstream_windows_cross')
    os.environ.setdefault('PREVIOUS_RELEASES_DIR', str(Path.cwd() / 'previous_releases'))
    if product == 'bitcoin':
        getattr(driver, step)()
    elif step == 'run_unit_tests':
        # Upstream's command list with the PoCX unit test binary.
        os.environ['DIR_UNIT_TEST_DATA'] = str(Path.cwd() / 'unit_test_data')
        for command in (['./bin/test_bitcoin-qt.exe'],
                        ['./bin/test_pocx.exe', '-l', 'test_suite'],
                        ['./src/secp256k1/bin/exhaustive_tests.exe'],
                        ['./src/secp256k1/bin/noverify_tests.exe'],
                        ['./src/secp256k1/bin/tests.exe'],
                        ['./src/univalue/object.exe'],
                        ['./src/univalue/unitester.exe']):
            driver.run(command)
    else:
        # There is no build tree here: upstream runs test/functional from the
        # checkout. Put the PoCX selection in its place, then run upstream's step.
        sys.path.insert(0, str(ROOT / 'test/pocx'))
        import overlay
        staged = overlay.assemble(ROOT / 'pocx-test') / 'functional'
        shutil.rmtree(ROOT / 'test/functional')
        shutil.move(staged, ROOT / 'test/functional')
        # rpc_help.py reads the product from the build tree's CMake cache.
        cache = ROOT / 'CMakeCache.txt'
        if not cache.exists():
            cache.write_text('ENABLE_POCX:BOOL=ON\n', encoding='utf8')
        driver.run_functional_tests()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    jobs = parser.add_subparsers(dest='job', required=True)
    job = jobs.add_parser('native')
    job.add_argument('ci_type', choices=('standard', 'fuzz'))
    job.add_argument('step', choices=('generate',))
    job = jobs.add_parser('cross')
    job.add_argument('step', choices=('run_unit_tests', 'run_functional_tests'))
    args = parser.parse_args()
    product = os.environ.get('CI_PRODUCT', 'pocx')
    if product not in ('bitcoin', 'pocx'):
        parser.error('CI_PRODUCT must be bitcoin or pocx')
    if args.job == 'native':
        native_generate(product, args.ci_type)
    else:
        cross(product, args.step)


if __name__ == '__main__':
    main()
