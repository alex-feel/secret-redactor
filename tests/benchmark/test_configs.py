"""Tests of the shipped benchmark configurations in `benchmark.configs`."""

import random
from collections.abc import Mapping
from pathlib import Path

import pytest

from benchmark import configs
from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Span

SEED = 20261208
UNNAMED = synth.make_password(random.Random(SEED), 14, alphabet=synth.ALNUM)


class FakeModel:
    """A model stage that reports the word `marker` wherever it occurs and records its life."""

    def __init__(self, name: str, log: list[str]) -> None:
        self.name = name
        self._log = log
        log.append(f'open {name}')

    def detect(self, text: str) -> list[Span]:
        at = text.find('marker')
        return [] if at < 0 else [Span(at, at + len('marker'), Kind.SECRET)]

    def close(self) -> None:
        self._log.append(f'close {self.name}')


@pytest.fixture
def log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[str]:
    events: list[str] = []

    def newmean(model_dir: Path) -> FakeModel:
        assert model_dir == tmp_path
        return FakeModel('newmean', events)

    def onnx(model_dir: Path) -> FakeModel:
        assert model_dir == tmp_path
        return FakeModel('newmean-onnx', events)

    def transformers(model_dir: Path, labels: Mapping[str, str]) -> FakeModel:
        assert model_dir == tmp_path
        assert labels == {'PASSWORD': 'password'}
        return FakeModel('transformers', events)

    monkeypatch.setattr(configs, 'newmean_model', newmean)
    monkeypatch.setattr(configs, 'onnx_model', onnx)
    monkeypatch.setattr(configs, 'transformers_model', transformers)
    return events


def stages_of(name: str, model_dir: Path | None, text: str, labels: Mapping[str, str] | None = None) -> set[str]:
    with configs.open_redactor(name, model_dir, labels) as redactor:
        return {stage for finding in redactor.find(text) for stage in finding.stages}


def test_the_checked_configurations_are_the_five_shipped_ones() -> None:
    assert configs.CHECKED == ('rules', 'model', 'default', 'default-onnx', 'default-password-shapes')
    assert set(configs.CONFIGURATIONS) == {*configs.CHECKED, 'transformers'}
    assert all(configs.CONFIGURATIONS[name].description for name in configs.CONFIGURATIONS)


def test_only_the_rules_configuration_needs_no_model() -> None:
    assert [name for name, config in configs.CONFIGURATIONS.items() if not config.needs_model] == ['rules']


def test_the_rules_configuration_runs_the_default_rules_alone() -> None:
    password = synth.make_password(random.Random(SEED), 16, alphabet=synth.ALNUM)
    with configs.open_redactor('rules') as redactor:
        assert redactor.redact(f'password: {password}') == 'password: [redacted password 1]'
        assert redactor.find(f'marker {UNNAMED}') == ()


def test_each_model_configuration_composes_its_steps(log: list[str], tmp_path: Path) -> None:
    password = synth.make_password(random.Random(SEED), 16)
    text = f'marker and password: {password}, then {UNNAMED}!'
    shaped = f'marker {UNNAMED[:4]}!{UNNAMED[4:]}'
    labels = {'PASSWORD': 'password'}

    assert stages_of('model', tmp_path, text) == {'newmean'}
    assert stages_of('default', tmp_path, text) == {'newmean', 'keywords', 'key-values'}
    assert stages_of('default-onnx', tmp_path, text) == {'newmean-onnx', 'keywords', 'key-values'}
    assert stages_of('transformers', tmp_path, text, labels) == {'transformers', 'keywords', 'key-values'}
    assert 'password-shapes' not in stages_of('default', tmp_path, shaped)
    assert 'password-shapes' in stages_of('default-password-shapes', tmp_path, shaped)
    order = ('newmean', 'newmean', 'newmean-onnx', 'transformers', 'newmean', 'newmean')
    assert log == [f'{event} {name}' for name in order for event in ('open', 'close')]


PARTIAL_WORD = 'bluefinch42'
HOST = 'git.example.net'
COMPOSED = f'see {PARTIAL_WORD} and https://{HOST}/team/repo now'


class PartialModel:
    """A model stage that reports the start of `PARTIAL_WORD` and the host of the URL in `COMPOSED`."""

    def __init__(self, name: str) -> None:
        self.name = name

    def detect(self, text: str) -> list[Span]:
        spans: list[Span] = []
        for part in (PARTIAL_WORD[:4], HOST):
            at = text.find(part)
            if at >= 0:
                spans.append(Span(at, at + len(part), Kind.SECRET))
        return spans

    def close(self) -> None:
        pass


@pytest.fixture
def partial(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def newmean(model_dir: Path) -> PartialModel:
        assert model_dir == tmp_path
        return PartialModel('newmean')

    def onnx(model_dir: Path) -> PartialModel:
        assert model_dir == tmp_path
        return PartialModel('newmean-onnx')

    def transformers(model_dir: Path, labels: Mapping[str, str]) -> PartialModel:
        assert (model_dir, labels) == (tmp_path, {'PASSWORD': 'password'})
        return PartialModel('transformers')

    monkeypatch.setattr(configs, 'newmean_model', newmean)
    monkeypatch.setattr(configs, 'onnx_model', onnx)
    monkeypatch.setattr(configs, 'transformers_model', transformers)


def spans_of(name: str, model_dir: Path, text: str) -> list[tuple[str, tuple[str, ...]]]:
    with configs.open_redactor(name, model_dir, {'PASSWORD': 'password'}) as redactor:
        return [(text[f.start : f.end], f.stages) for f in redactor.find(text)]


@pytest.mark.usefixtures('partial')
@pytest.mark.parametrize(
    ('name', 'model'),
    [
        ('default', 'newmean'),
        ('default-onnx', 'newmean-onnx'),
        ('default-password-shapes', 'newmean'),
        ('transformers', 'transformers'),
    ],
)
def test_each_default_steps_configuration_widens_its_model_and_vetoes_harmless_shapes(
    name: str, model: str, tmp_path: Path
) -> None:
    with configs.open_redactor('rules') as rules:
        assert rules.find(COMPOSED) == ()
    assert spans_of('model', tmp_path, COMPOSED) == [(PARTIAL_WORD[:4], ('newmean',)), (HOST, ('newmean',))]

    assert spans_of(name, tmp_path, COMPOSED) == [(PARTIAL_WORD, (model,))]


def test_a_model_stage_is_closed_when_the_body_fails(log: list[str], tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match='boom'), configs.open_redactor('default', tmp_path):
        raise RuntimeError('boom')
    assert log == ['open newmean', 'close newmean']


@pytest.mark.parametrize('name', ['model', 'default', 'default-onnx', 'default-password-shapes', 'transformers'])
def test_a_model_configuration_without_a_model_directory_is_refused(name: str) -> None:
    with pytest.raises(configs.UsageError, match='--model-dir'), configs.open_redactor(name):
        pass


def test_the_transformers_configuration_without_labels_is_refused(tmp_path: Path) -> None:
    with pytest.raises(configs.UsageError, match='--label'), configs.open_redactor('transformers', tmp_path):
        pass


def test_an_unknown_configuration_is_refused() -> None:
    with pytest.raises(configs.UsageError, match="unknown configuration 'nope'"), configs.open_redactor('nope'):
        pass


def test_label_arguments_parse_into_a_mapping() -> None:
    assert configs.parse_labels(['PASSWORD=password', 'API_KEY=api key']) == {
        'PASSWORD': Kind.PASSWORD,
        'API_KEY': Kind.API_KEY,
    }
    for malformed in ('PASSWORD', '=password', 'PASSWORD='):
        with pytest.raises(configs.UsageError, match='LABEL=KIND'):
            configs.parse_labels([malformed])


@pytest.mark.model
@pytest.mark.onnx
@pytest.mark.parametrize('name', ['model', 'default', 'default-onnx', 'default-password-shapes'])
def test_every_model_configuration_loads_the_model_files(name: str, model_dir: Path) -> None:
    password = synth.make_password(random.Random(SEED), 16, alphabet=synth.ALNUM)
    text = f'the staging password is {password} rotate it'
    with configs.open_redactor(name, model_dir) as redactor:
        findings = redactor.find(text)
    start = text.index(password)
    model = 'newmean-onnx' if name == 'default-onnx' else 'newmean'
    assert any(f.start < start + len(password) and start < f.end and model in f.stages for f in findings)
