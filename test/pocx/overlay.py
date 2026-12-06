#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin PoCX developers
# Distributed under the MIT software license; see COPYING.
"""Assemble the PoCX functional and fuzz test runners in a build tree's test directory.

functional/ becomes upstream's test/functional with the PoCX files of
manifest.json laid over it, run by upstream's own test_runner.py:

- adapted tests replace the upstream test of the same name,
- native tests are added and listed in the runner's BASE_SCRIPTS,
- tests that only exercise proof of work are removed,
- PoCX framework, data and mock files replace their upstream counterparts.

fuzz/test_runner.py becomes fuzz_runner.py, which adds the PoCX seed inputs to
the corpus and then runs upstream's fuzz runner.

Files are copied, never linked: tests locate their data relative to themselves.
Run it again (or re-run cmake) after editing a test.
"""
import argparse
import ast
import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = ROOT / 'test/functional'
OWNED = ROOT / 'test/pocx'
SCRIPT_LISTS = ('BASE_SCRIPTS', 'EXTENDED_SCRIPTS')


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate key in manifest.json')
    return result


def upstream_scripts(runner):
    """The script names of upstream's runner and the last lines of its BASE_SCRIPTS and NON_SCRIPTS lists."""
    constants, names, ends = {}, set(), {}
    for node in ast.parse(runner).body:
        if not isinstance(node, ast.Assign) or not isinstance(node.targets[0], ast.Name):
            continue
        name = node.targets[0].id
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            constants[name] = node.value.value
        if name in SCRIPT_LISTS:
            for item in node.value.elts:
                entry = item.value if isinstance(item, ast.Constant) else constants[item.id]
                names.add(entry.split()[0])
        if name in ('BASE_SCRIPTS', 'NON_SCRIPTS'):
            ends[name] = node.end_lineno
    if len(ends) != 2 or not names:
        raise ValueError('Could not read the script lists of test/functional/test_runner.py')
    return names, ends


def pocx_runner(runner, manifest):
    """Upstream's runner with the excluded tests unlisted and the native tests listed."""
    upstream, ends = upstream_scripts(runner)
    tests, reused, excluded = set(manifest['tests']), set(manifest['reused_tests']), set(manifest['excluded_tests'])
    unclassified = upstream - tests - reused - excluded
    unknown = (reused | excluded) - upstream
    if unclassified or unknown or reused & tests or excluded & (tests | reused):
        raise ValueError(f'manifest.json does not match upstream: unclassified={sorted(unclassified)} '
                         f'unknown={sorted(unknown)}')
    lines = runner.splitlines(keepends=True)
    native = ''.join(f'    {name!r},\n' for name in manifest['tests'] if name not in upstream)
    # NON_SCRIPTS follows BASE_SCRIPTS: insert there first, so the BASE_SCRIPTS line number stays valid.
    lines.insert(ends['NON_SCRIPTS'] - 1, ''.join(f'    "{name}",  # PoCX: proof of work only\n' for name in sorted(excluded)))
    lines.insert(ends['BASE_SCRIPTS'] - 1, '    # PoCX: native tests\n' + native)
    kept = [line for line in lines
            if not (line.strip().startswith("'") and line.strip().strip("',").split()[0] in excluded)]
    if len(lines) - len(kept) < len(excluded):
        raise ValueError('An excluded test is not listed literally in test/functional/test_runner.py')
    return ''.join(kept)


def assemble(test_dir):
    manifest = json.loads((OWNED / 'manifest.json').read_text(encoding='utf-8'), object_pairs_hook=unique_object)
    destination = (Path(test_dir) / 'functional').resolve()
    if destination == UPSTREAM or UPSTREAM.is_relative_to(destination) or destination.is_relative_to(OWNED):
        raise ValueError('The destination must not be a source directory')
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(UPSTREAM, destination, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
    for name in manifest['excluded_tests']:
        (destination / name).unlink()
    # Upstream framework modules that PoCX replaces stay importable under a second name.
    for name, source in manifest['framework_copies'].items():
        shutil.copyfile(UPSTREAM / source, destination / name)
    for section in ('replacements', 'framework_additions', 'support_replacements', 'tests'):
        for name, source in manifest[section].items():
            if section != 'framework_additions' and section != 'tests' and not (UPSTREAM / name).is_file():
                raise ValueError(f'{section}: {name} replaces nothing in test/functional')
            target = destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(OWNED / source, target)
    runner = pocx_runner((UPSTREAM / 'test_runner.py').read_text(encoding='utf-8'), manifest)
    (destination / 'test_runner.py').write_text(runner, encoding='utf-8', newline='\n')
    fuzz_runner = destination.parent / 'fuzz/test_runner.py'
    fuzz_runner.parent.mkdir(exist_ok=True)
    fuzz_runner.unlink(missing_ok=True)
    shutil.copyfile(OWNED / 'fuzz_runner.py', fuzz_runner)
    fuzz_runner.chmod(0o755)  # CI executes it directly
    return destination.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('test_dir', type=Path, help='the test directory of a build tree, e.g. build/test')
    args = parser.parse_args()
    print(f'PoCX functional and fuzz tests assembled in {assemble(args.test_dir)}')


if __name__ == '__main__':
    sys.exit(main())
