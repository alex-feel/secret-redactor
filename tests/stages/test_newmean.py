"""Tests of the default model stage, which adapts the newmean-pii package."""

import random
import shutil
import socket
import string
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from dataclasses import field
from pathlib import Path

import newmean_pii
import pytest

from secret_redactor import _manifest
from secret_redactor._stage import Stage
from secret_redactor._stage import SupportsClose
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError
from secret_redactor.stages import NewmeanStage

FETCH_LINE = 'run: python -m secret_redactor fetch-model <dir>'
PASSWORD_ALPHABET = string.ascii_letters + string.digits + '!#%'


def make_password(rng: random.Random) -> str:
    return ''.join(rng.choice(PASSWORD_ALPHABET) for _ in range(16))


def password_texts(seed: int, count: int) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    texts = []
    for _ in range(count):
        password = make_password(rng)
        texts.append((f'the staging password is {password}, rotate it', password))
    return texts


class FakeVendorRedactor:
    """Stands in for one `newmean_pii.Redactor`, returning the spans its vendor double holds."""

    def __init__(self, vendor: 'FakeVendor') -> None:
        self.vendor = vendor
        self.close_calls = 0
        self.texts: list[str] = []

    def detect(self, text: str) -> list[newmean_pii.Span]:
        self.texts.append(text)
        return list(self.vendor.spans)

    def close(self) -> None:
        self.close_calls += 1


@dataclass
class FakeVendor:
    """Stands in for `newmean_pii.Redactor`, recording how each redactor was built."""

    spans: list[newmean_pii.Span] = field(default_factory=list[newmean_pii.Span])
    calls: list[tuple[str, dict[str, object]]] = field(default_factory=list[tuple[str, dict[str, object]]])
    redactors: list[FakeVendorRedactor] = field(default_factory=list[FakeVendorRedactor])

    def build(self, size: str, **options: object) -> FakeVendorRedactor:
        self.calls.append((size, options))
        redactor = FakeVendorRedactor(self)
        self.redactors.append(redactor)
        return redactor


@pytest.fixture
def fake_vendor(monkeypatch: pytest.MonkeyPatch) -> FakeVendor:
    vendor = FakeVendor()
    monkeypatch.setattr(newmean_pii, 'Redactor', vendor.build)
    return vendor


def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: socket.socket, address: object) -> None:
        del self, address
        raise AssertionError('the model stage opened a network connection')

    monkeypatch.setattr(socket.socket, 'connect', refuse)


def test_builds_the_vendor_redactor_for_the_large_model_with_only_the_secret_label(
    fake_vendor: FakeVendor, tmp_path: Path
) -> None:
    NewmeanStage(tmp_path, sensitivity=0.25)

    assert fake_vendor.calls == [
        ('large', {'variant': 'q4e', 'labels': ['SECRET'], 'model_dir': tmp_path, 'sensitivity': 0.25}),
    ]


def test_sensitivity_defaults_to_zero(fake_vendor: FakeVendor, tmp_path: Path) -> None:
    NewmeanStage(str(tmp_path))

    ((_, options),) = fake_vendor.calls
    assert options['sensitivity'] == 0.0
    assert options['model_dir'] == str(tmp_path)


def test_is_a_closable_stage_named_newmean(fake_vendor: FakeVendor, tmp_path: Path) -> None:
    del fake_vendor
    stage = NewmeanStage(tmp_path)

    assert stage.name == 'newmean'
    assert isinstance(stage, Stage)
    assert isinstance(stage, SupportsClose)


def test_detect_reports_secret_spans_as_the_secret_kind(fake_vendor: FakeVendor, tmp_path: Path) -> None:
    fake_vendor.spans = [newmean_pii.Span(4, 9, 'SECRET', 'model'), newmean_pii.Span(12, 20, 'SECRET', 'model')]
    stage = NewmeanStage(tmp_path)

    spans = stage.detect('abcdefghijklmnopqrstuvwxyz')

    assert spans == [Span(4, 9, Kind.SECRET), Span(12, 20, Kind.SECRET)]
    assert fake_vendor.redactors[0].texts == ['abcdefghijklmnopqrstuvwxyz']


def test_detect_drops_every_label_other_than_secret(fake_vendor: FakeVendor, tmp_path: Path) -> None:
    fake_vendor.spans = [
        newmean_pii.Span(0, 4, 'PERSON', 'model'),
        newmean_pii.Span(5, 9, 'SECRET', 'model'),
        newmean_pii.Span(10, 14, 'EMAIL', 'model'),
    ]
    stage = NewmeanStage(tmp_path)

    assert stage.detect('abcd efgh ijkl') == [Span(5, 9, Kind.SECRET)]


def test_a_package_loading_another_model_version_is_rejected(
    fake_vendor: FakeVendor, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(newmean_pii, 'MODEL_VERSION', '9.9.9')

    with pytest.raises(ModelFilesError, match=r'9\.9\.9') as raised:
        NewmeanStage(tmp_path)

    assert _manifest.VERSION in str(raised.value)
    assert fake_vendor.calls == []


def test_a_vendor_model_file_error_becomes_model_files_error_with_the_fetch_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    vendor_error = newmean_pii.ModelFileError('tokenizer.web.json does not match the published file')

    def failing(*args: object, **kwargs: object) -> None:
        del args, kwargs
        raise vendor_error

    monkeypatch.setattr(newmean_pii, 'Redactor', failing)

    with pytest.raises(ModelFilesError) as raised:
        NewmeanStage(tmp_path)

    assert str(raised.value).splitlines() == ['tokenizer.web.json does not match the published file', FETCH_LINE]
    assert raised.value.__cause__ is vendor_error


@pytest.mark.parametrize('sensitivity', [float('nan'), float('inf'), float('-inf')])
def test_a_non_finite_sensitivity_is_a_configuration_error(tmp_path: Path, sensitivity: float) -> None:
    with pytest.raises(ConfigurationError, match='sensitivity') as raised:
        NewmeanStage(tmp_path / 'absent', sensitivity=sensitivity)

    assert isinstance(raised.value.__cause__, ValueError)


def test_close_releases_the_vendor_model_and_later_calls_fail(fake_vendor: FakeVendor, tmp_path: Path) -> None:
    stage = NewmeanStage(tmp_path)

    stage.close()
    stage.close()

    assert fake_vendor.redactors[0].close_calls == 1
    with pytest.raises(RedactorClosedError, match='newmean'):
        stage.detect('text')
    assert fake_vendor.redactors[0].texts == []


def test_context_manager_closes_the_stage(fake_vendor: FakeVendor, tmp_path: Path) -> None:
    with NewmeanStage(tmp_path) as stage:
        assert stage.detect('text') == []

    assert fake_vendor.redactors[0].close_calls == 1
    with pytest.raises(RedactorClosedError):
        stage.detect('text')


def test_a_missing_model_directory_is_a_model_files_error(tmp_path: Path) -> None:
    with pytest.raises(ModelFilesError) as raised:
        NewmeanStage(tmp_path / 'absent')

    assert str(raised.value).endswith(FETCH_LINE)
    assert isinstance(raised.value.__cause__, newmean_pii.ModelFileError)


@pytest.mark.model
def test_loads_offline_and_finds_a_generated_password(model_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    no_network(monkeypatch)
    with NewmeanStage(model_dir) as stage:
        for text, password in password_texts(41, 3):
            start = text.index(password)
            assert stage.detect(text) == [Span(start, start + len(password), Kind.SECRET)]


@pytest.mark.model
def test_leaves_personal_data_alone(model_dir: Path) -> None:
    with NewmeanStage(model_dir) as stage:
        assert stage.detect('Write to Maria Lopez at maria@example.com or call +1 555 0100.') == []


@pytest.mark.model
@pytest.mark.parametrize('altered', ['tokenizer.web.json', 'onnx/model_q4e.onnx'])
def test_an_altered_model_file_is_a_model_files_error(model_dir: Path, tmp_path: Path, altered: str) -> None:
    copy = tmp_path / 'model'
    shutil.copytree(model_dir, copy)
    target = copy / altered
    content = bytearray(target.read_bytes())
    content[len(content) // 2] ^= 0x01
    target.write_bytes(bytes(content))

    with pytest.raises(ModelFilesError) as raised:
        NewmeanStage(copy)

    assert altered.rsplit('/', 1)[-1] in str(raised.value)
    assert str(raised.value).endswith(FETCH_LINE)


@pytest.mark.model
def test_two_threads_detecting_at_once_match_sequential_calls(model_dir: Path) -> None:
    texts = [text for text, _ in password_texts(43, 8)]
    with NewmeanStage(model_dir) as stage:
        sequential = [stage.detect(text) for text in texts]

        def detect_all(order: Iterable[int]) -> dict[int, list[Span]]:
            return {index: stage.detect(texts[index]) for index in order}

        with ThreadPoolExecutor(max_workers=2) as pool:
            forward = pool.submit(detect_all, range(len(texts)))
            backward = pool.submit(detect_all, reversed(range(len(texts))))
            results = [forward.result(), backward.result()]

    for result in results:
        assert [result[index] for index in range(len(texts))] == sequential
    assert all(spans for spans in sequential)
