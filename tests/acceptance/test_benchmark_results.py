"""The committed benchmark results are what the generator, the shipped configurations and the scorer produce."""

import io
import json
from pathlib import Path

import pytest

from benchmark import cli
from benchmark import configs
from benchmark import run


@pytest.mark.benchmark
@pytest.mark.model
@pytest.mark.onnx
def test_benchmark_reproduces_results_table(model_dir: Path) -> None:
    stored = json.loads((run.RESULTS_DIR / 'results.json').read_text(encoding='utf-8'))
    choices = [argument for name in configs.CHECKED for argument in ('--config', name)]
    settings = ['--seed', str(stored['seed']), '--size', str(stored['size'])]
    out = io.StringIO()

    code = cli.main(['run', *choices, '--model-dir', str(model_dir), *settings, '--check'], out=out)

    report = out.getvalue()
    assert code == 0, report[report.find('The counts differ') :]
    assert 'The counts match results.json.' in report
