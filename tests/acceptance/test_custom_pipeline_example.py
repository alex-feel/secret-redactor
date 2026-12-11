"""The documented full-control example runs as written and is quoted in the docs as it is in the file.

The example adds a custom rule stage and a second model stage to the default model and the built-in
rules. The second model here is a tiny BERT token classifier with seeded random weights, built in a
temporary directory with the label names the example maps, so whatever it tags reaches the pipeline.
"""

from __future__ import annotations

import importlib.util
import os
import random
import re
import shutil
import string
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType

import pytest

from benchmark import synth
from secret_redactor import Stage
from tests.stages import russian
from tests.transformers_model import write_random_model

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / 'examples' / 'custom_pipeline.py'
PIPELINE_DOC = ROOT / 'docs' / 'pipeline.md'
SECTION = '## A pipeline under full control'
SEED = 20261209
WORDS = ('was', 'pasted', 'into', 'the', 'deploy', 'notes', 'yesterday')
TAGS = ('O', 'B-PASSWORD', 'I-PASSWORD', 'B-AUTH_TOKEN', 'I-AUTH_TOKEN', 'B-SECRET_KEY', 'I-SECRET_KEY')
"""The second model's tags carry the labels the example maps, so none of its findings is dropped."""
UNMAPPED_TAGS = ('O', 'B-OTHER', 'I-OTHER')
"""Tags whose label the example does not map, so a second model with them adds no finding."""


def make_acme_key(rng: random.Random) -> str:
    """Return a key of the example's made-up format, built at run time.

    Returns:
        `acme_live_` followed by 32 random lowercase hexadecimal digits.
    """
    return 'acme_live_' + ''.join(rng.choice('0123456789abcdef') for _ in range(32))


def load_example() -> ModuleType:
    """Import the example from its file, as a script beside the package rather than a module of it.

    Returns:
        The example module.
    """
    spec = importlib.util.spec_from_file_location('custom_pipeline', EXAMPLE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recording_close[S: Stage](original: Callable[[S], None], closed: list[str]) -> Callable[[S], None]:
    """Wrap a stage class's close so that each call records the stage name before closing it.

    Returns:
        The wrapped close.
    """

    def close(stage: S) -> None:
        closed.append(stage.name)
        original(stage)

    return close


@pytest.mark.model
@pytest.mark.transformers
def test_documented_custom_pipeline_example(model_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from secret_redactor.stages import NewmeanStage
    from secret_redactor.stages.transformers import TransformersTokenClassifier

    closed: list[str] = []
    monkeypatch.setattr(NewmeanStage, 'close', recording_close(NewmeanStage.close, closed))
    monkeypatch.setattr(TransformersTokenClassifier, 'close', recording_close(TransformersTokenClassifier.close, closed))
    second_dir = write_random_model(tmp_path / 'second-model', WORDS, seed=SEED, tags=TAGS)
    example = load_example()
    rng = random.Random(SEED)
    pasted, assigned = make_acme_key(rng), make_acme_key(rng)

    alone = f'{pasted} was pasted into the deploy notes yesterday'
    # The built-in rules read a value assigned to a password-named variable as a password; the custom
    # stage comes first, so its kind wins.
    named = f'export DB_PASSWORD={assigned}'

    # A commit id and a long link path segment are shapes the default model flags and the allowlist
    # marks harmless. A second model whose labels the example does not map finds nothing, so the
    # veto alone decides whether they stay.
    quiet_dir = write_random_model(tmp_path / 'quiet-model', WORDS, seed=SEED, tags=UNMAPPED_TAGS)
    commit = ''.join(rng.choice('0123456789abcdef') for _ in range(40))
    segment = ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(40))
    harmless = f'{pasted} was pasted next to commit {commit} and https://example.com/reset/{segment}'

    alone_result = example.redact_with_two_models(alone, str(model_dir), str(second_dir))
    closed_after_one_call = sorted(closed)
    named_result = example.redact_with_two_models(named, str(model_dir), str(second_dir))
    harmless_result = example.redact_with_two_models(harmless, str(model_dir), str(quiet_dir))

    assert pasted not in alone_result
    assert alone_result.startswith('[redacted api key 1]')
    assert closed_after_one_call == ['newmean', 'transformers']
    assert assigned not in named_result
    assert '[redacted api key ' in named_result
    assert pasted not in harmless_result
    assert f'commit {commit} and https://example.com/reset/{segment}' in harmless_result


@pytest.mark.model
@pytest.mark.transformers
def test_example_script_redacts_every_line_of_standard_input(model_dir: Path, tmp_path: Path) -> None:
    models = tmp_path / 'models'
    shutil.copytree(model_dir, models / 'pii-large')
    write_random_model(models / 'second-model', WORDS, seed=SEED, tags=TAGS)
    key = make_acme_key(random.Random(SEED))
    text = f'the deploy notes from yesterday\n{key} was pasted into them\n'

    run = subprocess.run([sys.executable, str(EXAMPLE)], input=text, capture_output=True, text=True, cwd=tmp_path, check=False)

    assert run.returncode == 0, run.stderr
    assert run.stdout == 'the deploy notes from yesterday\n[redacted api key 1] was pasted into them\n'


@pytest.mark.model
@pytest.mark.transformers
def test_example_script_reads_and_writes_utf_8_whatever_the_locale(model_dir: Path, tmp_path: Path) -> None:
    models = tmp_path / 'models'
    shutil.copytree(model_dir, models / 'pii-large')
    write_random_model(models / 'second-model', WORDS, seed=SEED, tags=TAGS)
    password = synth.random_string(random.Random(SEED), synth.ALNUM, 10) + 'Q7'
    lead = f'{russian.PASSWORD} {russian.FOR} {russian.SERVER}:'
    text = f'{russian.USERS}\n{lead} {password}\n'
    # A stream encoding other than UTF-8, as a Windows code page gives, decodes these bytes into
    # other letters or fails on them.
    environment = {**os.environ, 'PYTHONIOENCODING': 'cp1252', 'PYTHONUTF8': '0'}

    run = subprocess.run(
        [sys.executable, str(EXAMPLE)], input=text.encode(), capture_output=True, cwd=tmp_path, env=environment, check=False
    )

    assert run.returncode == 0, run.stderr.decode(errors='replace')
    redacted = run.stdout.decode()
    # The second model has random weights, so which kind wins the region is not fixed here.
    assert re.fullmatch(rf'{russian.USERS}\n{lead} \[redacted [a-z ]+ 1\]\n', redacted), redacted


def test_pipeline_doc_quotes_the_example_file() -> None:
    page = PIPELINE_DOC.read_text(encoding='utf-8')
    section = page.split(f'\n{SECTION}\n', 1)[1].split('\n## ', 1)[0]
    quoted = section.split('```python\n', 1)[1].split('\n```\n', 1)[0] + '\n'

    assert quoted == EXAMPLE.read_text(encoding='utf-8')
