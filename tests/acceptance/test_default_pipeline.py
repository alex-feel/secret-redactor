"""The default pipeline: `Redactor.default` over the pinned model files, and `default_steps` around a model.

The tests marked `model` read the model files from the directory the test environment names. The
second-pass tests separate what the library promises for a pipeline with a model stage, which holds
whatever the model returns, from what it only measures: the model reads context, and a first pass
changes the context around every value it replaces.
"""

import random
import shutil
import socket
from collections import Counter
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from benchmark import synth
from benchmark.generate import generate
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Kind
from secret_redactor import ModelFilesError
from secret_redactor import Redaction
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor.stages import NamingWords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction

SEED = 20261210
SPLITTING = '[](){}<>=:.,;!?$'
"""Password characters that a candidate split or a trailing-mark strip acts on."""

WHOLE_ALPHABET = synth.ALNUM + ''.join(mark for mark in synth.PASSWORD_SYMBOLS if mark not in SPLITTING)
SHORT_CASES = 60
"""How many short generated benchmark cases the model tests redact twice."""


def whole_password(rng: random.Random) -> str:
    """Draw a generated password of the four classes until one holds no character a candidate split acts on.

    Returns:
        A 12-character password the opt-in stage reports whole.
    """
    while True:
        password = synth.make_password(rng, 12, alphabet=WHOLE_ALPHABET)
        if not set(password) & set(SPLITTING):
            return password


SECOND_PASS_CHANGING = frozenset({'connection-string', 'private-key'})
"""The generated categories in which a second pass of the default pipeline changed texts when measured."""


def short_cases(*, exclude: frozenset[str] = frozenset()) -> list[str]:
    """Return the first generated benchmark texts that are short enough for a quick model run.

    Args:
        exclude: Categories whose cases are left out.

    Returns:
        Texts of at most 300 characters, in generation order.
    """
    cases = (case for case in generate() if case.category not in exclude)
    return [case.text for case in cases if len(case.text) <= 300][:SHORT_CASES]


def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every connection attempt fail and point the proxy variables at a closed port."""

    def refuse(self: socket.socket, address: object) -> None:
        del self, address
        raise AssertionError('the default pipeline opened a network connection')

    monkeypatch.setattr(socket.socket, 'connect', refuse)
    monkeypatch.setenv('HTTP_PROXY', 'http://127.0.0.1:9')
    monkeypatch.setenv('HTTPS_PROXY', 'http://127.0.0.1:9')


@pytest.mark.model
def test_default_pipeline_runs_offline_from_local_model_dir(
    model_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    no_network(monkeypatch)
    rng = random.Random(SEED)
    passwords = [synth.make_password(rng, 16) for _ in range(3)]

    with Redactor.default(model_dir) as redactor:
        for password in passwords:
            text = f'the staging password is {password} rotate it'
            redacted = redactor.redact(text)
            findings = redactor.find(text)

            assert password not in redacted
            assert [finding.placeholder for finding in findings] == ['[redacted password 1]']
            assert redacted == text.replace(password, findings[0].placeholder)
            assert 'newmean' in findings[0].stages

    copy = tmp_path / 'model'
    shutil.copytree(model_dir, copy)
    weights = copy / 'onnx' / 'model_q4e.onnx'
    content = bytearray(weights.read_bytes())
    content[len(content) // 2] ^= 0x01
    weights.write_bytes(bytes(content))
    with pytest.raises(ModelFilesError, match='fetch-model'):
        Redactor.default(copy)


@pytest.mark.model
def test_default_pipeline_finds_values_named_in_an_added_language(model_dir: Path) -> None:
    german = NamingWords(kinds={'password': ['kennwort']}, connectors=['lautet'], identifiers={'password': ['kennwort']})
    words = NamingWords.builtin().merged(german)
    value = synth.random_string(random.Random(SEED), synth.ALNUM, 16)
    texts = [f'das neue Kennwort lautet {value}', f'DB_KENNWORT={value}', f'Server=db.example.com;Kennwort={value}']

    with Redactor.default(model_dir, naming_words=words) as redactor:
        for text in texts:
            redaction = redactor.redact_with_findings(text)
            [finding] = [finding for finding in redaction.findings if finding.start <= text.index(value) < finding.end]

            assert value not in redaction.text
            assert finding.kind == Kind.PASSWORD
            assert {'key-values', 'keywords'} & set(finding.stages)


@pytest.mark.model
def test_one_default_redactor_serves_two_threads_at_once(model_dir: Path) -> None:
    texts = short_cases()[:16]
    with Redactor.default(model_dir) as redactor:
        sequential = [redactor.redact_with_findings(text) for text in texts]

        def redact_all(order: Iterable[int]) -> dict[int, Redaction]:
            return {index: redactor.redact_with_findings(texts[index]) for index in order}

        with ThreadPoolExecutor(max_workers=2) as pool:
            forward = pool.submit(redact_all, range(len(texts)))
            backward = pool.submit(redact_all, reversed(range(len(texts))))
            results = [forward.result(), backward.result()]

    for result in results:
        assert [result[index] for index in range(len(texts))] == sequential
    assert any(redaction.findings for redaction in sequential)


@pytest.mark.model
def test_default_pipeline_reports_no_placeholder(model_dir: Path) -> None:
    rng = random.Random(SEED + 1)
    texts = [
        f'[redacted password 1] the staging password is {synth.make_password(rng, 16)} rotate it [redacted token 2]',
        f'[redacted secret 3][redacted token 1] the staging password is {synth.make_password(rng, 16)} rotate it',
        '[redacted password 1] [redacted password 2] [redacted password 3] [redacted password 4]',
    ]

    with Redactor.default(model_dir) as redactor:
        redactions = [redactor.redact_with_findings(text) for text in texts]

    for text, redaction in zip(texts, redactions, strict=True):
        check_redaction(text, redaction)
    assert all(any('newmean' in finding.stages for finding in redaction.findings) for redaction in redactions[:2])
    assert redactions[2].text == texts[2]


@pytest.mark.model
def test_default_pipeline_second_pass_keeps_every_placeholder_and_numbers_after_them(model_dir: Path) -> None:
    written = 0
    with Redactor.default(model_dir) as redactor:
        for text in short_cases():
            first = redactor.redact(text)
            second = redactor.redact_with_findings(first)

            check_redaction(first, second)
            assert placeholders(first) <= placeholders(second.text)
            written += sum(placeholders(first).values())
    assert written > 0


@pytest.mark.model
def test_default_pipeline_second_pass_returned_its_input_on_the_measured_generated_categories(model_dir: Path) -> None:
    """Pin a measurement, not a promise: on these generated texts a second pass changed nothing.

    The categories left out are those where a measurement over the benchmark's generated cases saw a
    second pass change texts: in a few connection strings and key blocks, the model flags a number,
    such as a port, that it left alone on the first pass. URLs whose userinfo password was replaced
    are kept: the model flags the host, port and path glued behind the placeholder, and the allowlist
    reads such a URL as it reads the raw one and vetoes them.
    """
    with Redactor.default(model_dir) as redactor:
        for text in short_cases(exclude=SECOND_PASS_CHANGING):
            first = redactor.redact(text)
            assert redactor.redact(first) == first


def placeholders(text: str) -> Counter[str]:
    return Counter(text[start:end] for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text))


def test_password_shapes_stage_is_opt_in() -> None:
    rng = random.Random(SEED)
    silent_model = FakeStage('model')
    texts = [f'the new one for the shared box is {whole_password(rng)} from today' for _ in range(5)]

    assert not any(isinstance(stage, PasswordShapes) for stage in default_rules())
    assert not any(isinstance(step, PasswordShapes) for step in default_steps(silent_model))
    for text in texts:
        assert Redactor(default_rules()).redact(text) == text
        assert Redactor(default_steps(silent_model)).redact(text) == text
        assert Redactor([*default_steps(silent_model), PasswordShapes()]).redact(text) == (
            'the new one for the shared box is [redacted password 1] from today'
        )
