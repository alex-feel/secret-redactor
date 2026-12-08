"""The repository holds no string shaped like a provider token and no private key block."""

import random
import subprocess
import sys
from pathlib import Path

from benchmark import synth
from secret_redactor.stages import builtin_token_shapes

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools' / 'check_token_literals.py'


def check(paths: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *paths],
        capture_output=True,
        text=True,
        encoding='utf-8',
        cwd=ROOT,
        check=False,
    )


def tracked_files() -> list[str]:
    listing = subprocess.run(
        ['git', 'ls-files', '-z'],
        capture_output=True,
        cwd=ROOT,
        check=True,
    )
    return [name for name in listing.stdout.decode('utf-8').split('\0') if name and (ROOT / name).is_file()]


def test_repository_holds_no_token_literals(tmp_path: Path) -> None:
    files = tracked_files()
    assert 'tools/check_token_literals.py' in files
    assert 'src/secret_redactor/stages/_token_shapes_data.py' in files
    clean = check(files)
    assert clean.stdout == ''
    assert clean.returncode == 0

    rng = random.Random(20261208)
    shape = next(shape for shape in builtin_token_shapes() if shape.id == 'slack-bot-token')
    planted = tmp_path / 'planted.md'
    planted.write_text(f'the bot uses {synth.make_token(shape, rng)}\n', encoding='utf-8')
    flagged = check([*files, str(planted)])
    assert flagged.returncode == 1
    assert flagged.stdout.splitlines() == [f'{planted}:1:14: token (token-shapes)']
