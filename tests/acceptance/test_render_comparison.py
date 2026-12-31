"""The comparison page is written from `comparison.json` alone: by the last `--record` and by `render-comparison`.

The comparison documents are the made-up one of `tests.benchmark.comparison_data`, for which every
relation of the page holds, or a copy of it with one thing changed; the rows a test records are measured
on the generated cases with the `rules` configuration. One test reads the committed files: the page of
the repository is the one `render` gives for the committed data.
"""

import io
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from benchmark import cli
from benchmark import comparison
from benchmark import comparison_page
from benchmark import comparison_render
from benchmark import configs
from benchmark import generate
from benchmark import run
from benchmark.comparison import DEFAULT_RULE_TESTS
from benchmark.comparison import RULES
from benchmark.comparison import TOOL_LIKE
from benchmark.comparison import TOOL_RULE_TESTS
from tests.benchmark import comparison_data

ROOT = Path(__file__).resolve().parents[2]
TOOL_NAME = 'betterleaks'
"""The other tool's name, which only the comparison's own files of `benchmark/` hold."""

NAMING_FILES = ('comparison.json', 'comparison.md', 'comparison.py', 'comparison_page.py', 'dumpruletests/main.go')
"""The files of `benchmark/`, relative to it, that may name the other tool."""

LIBRARY = ['--library-commit', 'a' * 40]


def call(argv: list[str], results: Path) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, results_dir=results, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def write(results: Path, document: dict[str, Any]) -> bytes:
    data = run.dump(document).encode('utf-8')
    (results / 'comparison.json').write_bytes(data)
    return data


def test_the_command_writes_the_page_of_the_stored_data_and_leaves_the_data_as_it_was(tmp_path: Path) -> None:
    document = comparison_data.document()
    data = write(tmp_path, document)

    code, out, err = call(['render-comparison'], tmp_path)

    assert (code, err) == (0, '')
    assert out == f'wrote comparison.md in {tmp_path}\n'
    assert (tmp_path / 'comparison.md').read_text(encoding='utf-8') == comparison_render.render(document)
    assert (tmp_path / 'comparison.json').read_bytes() == data


def test_the_command_measures_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object, **__: object) -> None:
        raise AssertionError('the render command measured something')

    for module, name in ((configs, 'open_redactor'), (generate, 'generate'), (run, 'measure')):
        monkeypatch.setattr(module, name, refuse)
    monkeypatch.setattr('benchmark.case_sets.generate', refuse)
    write(tmp_path, comparison_data.document())

    code, _, err = call(['render-comparison'], tmp_path)

    assert (code, err) == (0, '')
    assert (tmp_path / 'comparison.md').exists()


def test_the_command_refuses_a_missing_or_unreadable_data_file(tmp_path: Path) -> None:
    code, _, err = call(['render-comparison'], tmp_path)
    assert code == 2
    assert 'comparison.json' in err

    (tmp_path / 'comparison.json').write_text('not JSON', encoding='utf-8')
    code, _, err = call(['render-comparison'], tmp_path)
    assert code == 2
    assert 'comparison.json' in err

    document = comparison_data.document()
    del document['rows']
    write(tmp_path, document)
    code, _, err = call(['render-comparison'], tmp_path)
    assert code == 2
    assert 'comparison.json' in err
    assert not (tmp_path / 'comparison.md').exists()


def test_the_command_leaves_the_page_when_a_row_is_missing_or_a_sentence_fails(tmp_path: Path) -> None:
    (tmp_path / 'comparison.md').write_bytes(b'the page as it was\r\n')
    rows = (RULES, DEFAULT_RULE_TESTS)

    document = comparison_data.document()
    for row in rows:
        del document['rows'][row]
    write(tmp_path, document)
    code, out, _ = call(['render-comparison'], tmp_path)
    assert code == 1
    assert all(row in out for row in rows)

    document = comparison_data.document()
    del document['rows'][TOOL_RULE_TESTS]['without_path']
    write(tmp_path, document)
    code, out, _ = call(['render-comparison'], tmp_path)
    assert code == 1
    assert 'without_path' in out
    assert TOOL_NAME not in out.lower()

    document = comparison_data.document()
    document['rows'][TOOL_LIKE]['letters'] = comparison_data.TOOL
    write(tmp_path, document)
    code, out, _ = call(['render-comparison'], tmp_path)
    assert code == 1
    claim = next(claim for claim in comparison_page.CLAIMS if not claim.holds(comparison.Facts(document)))
    assert claim.relation in out
    assert TOOL_NAME not in out.lower()
    assert (tmp_path / 'comparison.md').read_bytes() == b'the page as it was\r\n'


def test_a_record_with_rows_still_missing_names_them_without_the_other_tools_name(tmp_path: Path) -> None:
    code, out, _ = call(['run', '--config', 'rules', '--size', '20', *LIBRARY, '--record'], tmp_path)

    assert code == 0, out
    assert "The page is not written until these rows are stored: the other tool's row on the generated cases;" in out
    assert "the other tool's row on the rule tests; rules@rule-tests; default@rule-tests." in out
    assert TOOL_NAME not in out.lower()
    assert not (tmp_path / 'comparison.md').exists()


def _completed_but_for_rules(results: Path) -> dict[str, Any]:
    code, out, _ = call(['run', '--config', 'rules', '--size', '20', *LIBRARY, '--record'], results)
    assert code == 0, out
    measured = json.loads((results / 'comparison.json').read_text(encoding='utf-8'))
    document = comparison_data.document()
    document['settings'] = measured['settings']
    document['library'] = measured['library']
    document['sets']['generated'] = measured['sets']['generated']
    del document['rows'][RULES]
    write(results, document)
    return document


def test_the_record_that_completes_the_rows_writes_the_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _completed_but_for_rules(tmp_path)
    monkeypatch.setattr(comparison_page, 'CLAIMS', ())

    code, out, _ = call(['run', '--config', 'rules', '--size', '20', *LIBRARY, '--record'], tmp_path)

    assert code == 0, out
    assert 'wrote comparison.md' in out
    stored = json.loads((tmp_path / 'comparison.json').read_text(encoding='utf-8'))
    assert (tmp_path / 'comparison.md').read_text(encoding='utf-8') == comparison_render.render(stored)


def test_a_record_whose_rows_the_page_refuses_keeps_the_row_and_writes_no_page(tmp_path: Path) -> None:
    document = _completed_but_for_rules(tmp_path)
    document['rows'][TOOL_LIKE]['letters'] = comparison_data.TOOL
    write(tmp_path, document)

    code, out, _ = call(['run', '--config', 'rules', '--size', '20', *LIBRARY, '--record'], tmp_path)

    assert code == 1
    assert 'does not hold' in out
    stored = json.loads((tmp_path / 'comparison.json').read_text(encoding='utf-8'))
    assert RULES in stored['rows']
    assert not (tmp_path / 'comparison.md').exists()


def test_the_committed_page_is_rendered_from_the_committed_data() -> None:
    document = json.loads((run.RESULTS_DIR / 'comparison.json').read_text(encoding='utf-8'))

    assert (run.RESULTS_DIR / 'comparison.md').read_text(encoding='utf-8') == comparison_render.render(document)


def test_the_other_tools_name_stays_in_the_comparisons_own_files() -> None:
    benchmark = ROOT / 'benchmark'
    files = [path for path in benchmark.rglob('*') if path.is_file() and '__pycache__' not in path.parts]
    naming = {path.relative_to(benchmark).as_posix() for path in files if TOOL_NAME in path.read_text('utf-8').lower()}

    assert 'comparison.py' in naming
    assert naming <= set(NAMING_FILES)
    row_id = re.compile(rf"^[A-Z_]+ = '{TOOL_NAME}[^']*'$")
    lines = [line for line in (benchmark / 'comparison.py').read_text('utf-8').splitlines() if TOOL_NAME in line.lower()]
    assert lines
    assert [line for line in lines if not row_id.match(line)] == []
    for command in ('external', 'render-comparison'):
        result = subprocess.run(
            [sys.executable, '-m', 'benchmark', command, '--help'],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding='utf-8',
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert 'usage' in result.stdout
        assert TOOL_NAME not in result.stdout.lower()
    help_text = subprocess.run(
        [sys.executable, '-m', 'benchmark', 'render-comparison', '--help'],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding='utf-8',
        check=True,
    ).stdout
    assert 'render the comparison page from the stored comparison data, measuring nothing' in help_text
