"""The modules of `benchmark/` form layers: none imports, directly or through others, a module that imports it."""

import ast
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / 'benchmark'
MODULES = sorted(path.stem for path in PACKAGE.glob('*.py'))
"""The modules of the package, as its files name them."""

LOADED = sorted({*MODULES, 'cli'})
"""The modules each imported on its own: every file of the package, and the command line by name."""


def imported(module: str) -> set[str]:
    """Name the modules of the package that a module's import statements name, wherever they stand.

    Args:
        module: The module's name in the package.

    Returns:
        The names of the package's modules it imports.
    """
    tree = ast.parse((PACKAGE / f'{module}.py').read_text(encoding='utf-8'))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None and node.level == 0:
            names.add(node.module)
            names.update(f'{node.module}.{alias.name}' for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 1:
            base = f'benchmark.{node.module}' if node.module else 'benchmark'
            names.add(base)
            names.update(f'{base}.{alias.name}' for alias in node.names)
    return {name.split('.')[1] for name in names if name.startswith('benchmark.') and name.split('.')[1] in MODULES}


def cycle(graph: Mapping[str, set[str]]) -> list[str]:
    """Find a cycle in an import graph.

    Args:
        graph: The modules each module imports.

    Returns:
        The modules of one cycle, the first repeated at the end, or an empty list when there is none.
    """
    done: set[str] = set()

    def visit(node: str, path: list[str]) -> list[str]:
        if node in path:
            return [*path[path.index(node) :], node]
        if node in done:
            return []
        for target in sorted(graph.get(node, set())):
            found = visit(target, [*path, node])
            if found:
                return found
        done.add(node)
        return []

    for start in sorted(graph):
        found = visit(start, [])
        if found:
            return found
    return []


def test_the_search_finds_a_cycle_of_two_modules_that_import_each_other() -> None:
    assert cycle({'a': {'b'}, 'b': {'a'}, 'c': {'a'}}) == ['a', 'b', 'a']
    assert cycle({'a': {'b'}, 'b': {'c'}, 'c': set()}) == []


def test_no_module_of_the_package_imports_a_module_that_imports_it() -> None:
    graph = {module: imported(module) - {module} for module in MODULES}

    assert {'run', 'comparison', 'comparison_page', 'external'} <= set(MODULES)
    assert 'run' in graph['comparison']
    assert cycle(graph) == []
    assert graph['__main__'] == {'cli'}


@pytest.mark.parametrize('module', LOADED)
def test_each_module_imports_on_its_own_in_a_fresh_interpreter(module: str) -> None:
    name = 'benchmark' if module == '__init__' else f'benchmark.{module}'
    result = subprocess.run(
        [sys.executable, '-c', f'import {name}'], cwd=ROOT, capture_output=True, text=True, encoding='utf-8', check=False
    )
    assert (result.returncode, result.stderr) == (0, ''), result.stderr
