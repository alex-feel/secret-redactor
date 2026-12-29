"""The committed comparison data is what the other tool and the library measure on the tree that holds it.

The test runs by hand, on the commit that last changed `benchmark/comparison.json`, whose library is that
of the commit the page names: it repeats every command that stored the data, with `--check-record` in
place of `--record` and the library's commit and version as the data names them, and asserts that each
finds no difference. It needs the other tool's binary, named
by `SECRET_REDACTOR_TEST_BETTERLEAKS`, the dump of its rule tests, named by
`SECRET_REDACTOR_TEST_RULE_TESTS`, and the model files. Without one of them it fails and names what to
set; it never skips. On a later tree, whose rules differ, it lists what has changed since.
"""

import io
import json
import os

import pytest

from benchmark import cli
from benchmark import run

BINARY_VARIABLE = 'SECRET_REDACTOR_TEST_BETTERLEAKS'
DUMP_VARIABLE = 'SECRET_REDACTOR_TEST_RULE_TESTS'
CONFIG_VARIABLES = ('BETTERLEAKS_CONFIG', 'BETTERLEAKS_CONFIG_TOML')
"""The variables that would replace the tool's built-in configuration, which the rows were measured with."""

MARK = ['--marker-arg=--replacement=ZQXJ{n}JXQZ', '--plain-replacement', '[REDACTED]']
PATH_ARG = '--path-arg=--set-attr=path={path}'


def commands(binary: str, dump: str, model: str, tool: list[str], library: list[str]) -> list[list[str]]:
    """Build the commands that stored the comparison data, each with `--check-record`.

    Args:
        binary: The other tool's binary.
        dump: The dump of its rule tests.
        model: The model directory.
        tool: The arguments that name the tool and its version.
        library: The arguments that name the library's commit and version.

    Returns:
        The seven commands, in the order they stored the rows.
    """
    redact = ['--', binary, 'redact']
    external = ['external', *tool, *MARK, *library]
    configs = ['--config', 'rules', '--config', 'model', '--config', 'default', '--model-dir', model, *library]
    rule_configs = ['--config', 'rules', '--config', 'default']
    return [
        [*external, '--check-record', 'betterleaks', *redact],
        ['run', *configs, '--check-record'],
        [*external, '--union-with', 'model', '--model-dir', model, '--check-record', 'betterleaks+model', *redact],
        [*external, '--variant', 'like-for-like', '--check-record', 'betterleaks@like-for-like', *redact],
        ['run', *configs, '--variant', 'like-for-like', '--check-record'],
        [*external, '--rule-tests', dump, PATH_ARG, '--check-record', 'betterleaks@rule-tests', *redact],
        ['run', *rule_configs, '--rule-tests', dump, '--model-dir', model, *library, '--check-record'],
    ]


@pytest.mark.benchmark
@pytest.mark.model
def test_the_comparison_data_reproduces(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    binary, dump = os.environ.get(BINARY_VARIABLE), os.environ.get(DUMP_VARIABLE)
    if not binary or not dump:
        named = ['--tool', 'NAME', '--tool-version', 'VERSION']
        steps = commands('$BINARY', '$DUMP', '$MODEL_DIR', named, ['--library-commit', 'SHA', '--library-version', 'VERSION'])
        listed = '\n'.join('python -m benchmark ' + ' '.join(step) for step in steps)
        pytest.fail(
            f'set {BINARY_VARIABLE} to the binary of the version comparison.json names and {DUMP_VARIABLE} to the dump '
            'of its rule tests that benchmark/dumpruletests/main.go prints, as "Comparing another redactor" in '
            f'docs/benchmark.md says; the test then runs these commands with the values of comparison.json:\n{listed}'
        )
    model = request.getfixturevalue('model_dir')
    for variable in CONFIG_VARIABLES:
        monkeypatch.delenv(variable, raising=False)
    stored = json.loads((run.RESULTS_DIR / 'comparison.json').read_text(encoding='utf-8'))
    tool = ['--tool', stored['tool']['name'], '--tool-version', stored['tool']['version']]
    library = ['--library-commit', stored['library']['commit'], '--library-version', stored['library']['version']]

    for step in commands(binary, dump, str(model), tool, library):
        out = io.StringIO()
        code = cli.main(step, out=out)
        assert code == 0, f'{" ".join(step)}\n{out.getvalue()}'
