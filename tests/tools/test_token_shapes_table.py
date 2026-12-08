"""Tests of `tools/token_shapes_table.py`, which keeps the token-shape table of `docs/rules.md` in step with the data."""

import subprocess
import sys
from pathlib import Path

from secret_redactor.stages import builtin_token_shapes

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools' / 'token_shapes_table.py'
PAGE = ROOT / 'docs' / 'rules.md'


def run_tool(*arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *arguments],
        capture_output=True,
        text=True,
        encoding='utf-8',
        cwd=ROOT,
        check=False,
    )


def test_the_page_holds_the_current_table() -> None:
    result = run_tool('--check')

    assert result.returncode == 0, result.stdout + result.stderr
    page = PAGE.read_text(encoding='utf-8')
    for shape in builtin_token_shapes():
        assert f'| `{shape.id}` | {shape.kind} |' in page


def test_a_stale_page_is_reported_and_rewritten(tmp_path: Path) -> None:
    page = tmp_path / 'rules.md'
    original = PAGE.read_text(encoding='utf-8')
    page.write_text(original.replace('| `github-pat` | token |', '| `github-pat` | api key |'), encoding='utf-8', newline='\n')

    stale = run_tool('--check', '--page', str(page))
    rewritten = run_tool('--page', str(page))
    fresh = run_tool('--check', '--page', str(page))

    assert stale.returncode == 1
    assert 'does not hold the current token-shape table' in stale.stdout
    assert rewritten.returncode == 0
    assert fresh.returncode == 0
    assert page.read_text(encoding='utf-8') == original


def test_a_page_without_markers_fails(tmp_path: Path) -> None:
    page = tmp_path / 'rules.md'
    page.write_text('# Rules\n', encoding='utf-8')

    result = run_tool('--check', '--page', str(page))

    assert result.returncode != 0
    assert 'token-shapes:start' in result.stderr
