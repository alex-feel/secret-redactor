"""The worked example of adding a language on the rules page runs as written and keeps every rule stage.

The test takes the TOML file and the Python code of the example from the page as they stand, saves the
file under the name the code reads, runs the code, and checks the redactor it builds. Secret values in
the page are written as `...`, which no rule reports, so the test puts a generated value in their place.
"""

import ast
import random
import re
import runpy
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import builtin_token_shapes

ROOT = Path(__file__).resolve().parents[2]
RULES_DOC = ROOT / 'docs' / 'rules.md'
SECTION = '### Adding a language'
FENCE = re.compile(r'^```(\w+)\n(.*?)^```$', re.MULTILINE | re.DOTALL)
SEED = 20261210
RULE_NAMES = ('private-keys', 'token-shapes', 'url-credentials', 'auth-headers', 'key-values', 'keywords', 'entropy')


def example_blocks() -> dict[str, str]:
    """Return the first fenced block of each language in the section of the page that adds a language.

    Returns:
        The code of each block by the language its fence names.
    """
    page = RULES_DOC.read_text(encoding='utf-8')
    start = page.index(SECTION)
    end = page.index('\n## ', start)
    blocks: dict[str, str] = {}
    for match in FENCE.finditer(page, start, end):
        blocks.setdefault(match[1], match[2])
    return blocks


def redacted_texts(code: str) -> list[str]:
    """Return the string literals the code passes to `redact`.

    Returns:
        The texts, in the order the code holds them.
    """
    texts: list[str] = []
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'redact':
            [argument] = node.args
            assert isinstance(argument, ast.Constant)
            assert isinstance(argument.value, str)
            texts.append(argument.value)
    return texts


def one_text_per_rule(rng: random.Random) -> list[str]:
    """Return texts that together hold a secret of the shape each built-in rule stage looks for.

    Returns:
        A private key block, a provider token, a URL password, an authorization header, a German setting
        name, a German sentence and a long random value with no name.
    """
    [shape] = [shape for shape in builtin_token_shapes() if shape.id == 'github-pat']
    return [
        synth.make_pem_block(rng),
        f'the build uses {synth.make_token(shape, rng)} now',
        synth.make_credential_url(rng, synth.random_string(rng, synth.ALNUM, 16)).text,
        f'Authorization: Basic {synth.random_string(rng, synth.ALNUM, 24)}',
        f'DB_KENNWORT={synth.random_string(rng, synth.ALNUM, 16)}',
        f'das Kennwort lautet {synth.random_string(rng, synth.ALNUM, 16)}',
        f'see {synth.random_string(rng, synth.ALNUM, 40)} there',
    ]


def test_the_worked_example_of_adding_a_language_runs_as_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    blocks = example_blocks()
    (tmp_path / 'de.toml').write_text(blocks['toml'], encoding='utf-8')
    script = tmp_path / 'example.py'
    script.write_text(blocks['python'], encoding='utf-8')
    monkeypatch.chdir(tmp_path)

    redactor = runpy.run_path(str(script))['redactor']

    assert isinstance(redactor, Redactor)
    rng = random.Random(SEED)
    texts = redacted_texts(blocks['python'])
    assert len(texts) == 2
    for text in texts:
        value = synth.random_string(rng, synth.ALNUM, 16)
        assert text.count('...') == 1
        written = text.replace('...', value)
        assert redactor.redact(written) == written.replace(value, '[redacted password 1]')
    reported = {stage for text in one_text_per_rule(rng) for finding in redactor.find(text) for stage in finding.stages}
    assert reported == set(RULE_NAMES)
