"""Tests of the entropy stage on a file path with a line reference glued to it.

A browser, a bundler or a test runner prints the place of an error as the file and a line reference glued to it: `:`
and a line, `:` and a line and a column, or `:` and a first and a last line joined by `-`. A path that the file path
reading or the content address reading leaves, and that ends in a file extension before the reference, is left with
the reference too; every other value is read with the reference as before. Every hex run and random value is made up
at run time.
"""

import hashlib
import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from tests.stages.test_entropy_content_addresses import H8
from tests.stages.test_entropy_content_addresses import H32
from tests.stages.test_entropy_content_addresses import H40
from tests.stages.test_entropy_content_addresses import L34
from tests.stages.test_entropy_content_addresses import R8

H16 = hashlib.md5(b'fe made-up bundle 16').hexdigest()[:16]
"""A hex run of sixteen digits, as a bundler writes the content hash of a chunk."""

REFERENCES = [':12', ':1:20345', ':58-67']
"""A line, a line and a column, and a range of lines."""

BOTH_READINGS = [
    f'static/js/main.{H16}.chunk.js',
    'deploy/e2e-suites/smoke-run-nightly-release-builds.yaml',
    f'src/Components/main.{H16}.chunk.js',
    f'static\\js\\main.{H16}.chunk.js',
]
"""Paths whose one odd part is a short hex run, which the file path and the content address readings both leave."""

CONTENT_ADDRESS_READING = [f'dist/cache/{H40}/bundle.js', f'dist\\cache\\{H40}\\Bundle.js']
"""Paths with a hex run of 40 digits, which only the content address reading leaves."""

FILE_PATH_READING = [f'vault/backups/{H8}/qZxWvBnMkLpQ.sql.gz']
"""A path with a short hex part beside a word part that fails the word test, which only the file path reading leaves."""

OTHER_LEFT = [
    'qa/rh8ubx31/worker-builds-to-preview.json',
    f'./dist/cache/{H40}/bundle.js',
    f'~/static/js/main.{H16}.chunk.js',
    f'C:\\app\\static\\js\\main.{H16}.chunk.js',
]
"""Paths left with a glued reference by the readings as they stand: no hex run, and a path that opens as a path."""

LEFT_PATHS = BOTH_READINGS + CONTENT_ADDRESS_READING + FILE_PATH_READING + OTHER_LEFT


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def lines_of(value: str) -> list[str]:
    """Return a value as a token of its own in a sentence and in a stack-trace line as a runtime prints it."""
    return [f'see {value} now', f'    at render (http://localhost:3000/{value})', f'    at render ({value})']


@pytest.mark.parametrize('path', LEFT_PATHS)
@pytest.mark.parametrize('reference', REFERENCES)
def test_a_path_the_path_readings_leave_is_left_with_a_line_reference_glued_to_it(path: str, reference: str) -> None:
    for line in lines_of(path + reference):
        assert found(line) == [], line


@pytest.mark.parametrize(
    'value',
    [f'static/js/main.{H40}.chunk.js:12', f'registry.example.com/{R8}/{L34}/app.js:12'],
    ids=['bundle path with a long hex run', 'registry host and a long part'],
)
def test_a_value_shaped_as_an_image_reference_with_a_line_as_its_tag_is_left_whole(value: str) -> None:
    """The path readings judge the path before the line, where no tag is left for the image guard to see."""
    assert found(f'see {value} now') == []


STILL_REPORTED = [
    'qa/Rh8ubx31/worker-builds-to-preview.json',
    f'cache/{H32}/qZxWvBnMkLpQ.json',
]
"""Paths outside both readings: a mixed-case odd part with digits, and a random word part beside a hex run."""


@pytest.mark.parametrize('path', STILL_REPORTED)
@pytest.mark.parametrize('reference', ['', *REFERENCES])
def test_a_path_outside_both_readings_is_reported_with_a_line_reference_as_without_one(path: str, reference: str) -> None:
    value = path + reference

    assert found(f'see {value} now') == [value]


@pytest.mark.parametrize(
    ('reference', 'reported'),
    [('', True), (':1:20345', True), (':12', False), (':58-67', False)],
    ids=['bare', 'line and column', 'line', 'range'],
)
def test_a_lowercase_path_with_two_odd_parts_is_read_as_before(reference: str, reported: bool) -> None:
    """With a line or a range alone the value reads as an image reference with a release tag, judged part by part."""
    value = f'qa/rh8ubx31/q7z-builds-to-preview.json{reference}'

    assert found(f'see {value} now') == ([value] if reported else [])


RANDOM_28 = '9' + synth.random_string(random.Random(20270102), synth.ALNUM, 27)
"""Twenty-eight random letters and digits that open with a digit, so the value reads as no name before a `:`."""


@pytest.mark.parametrize(
    'value',
    [
        f'{RANDOM_28}.key:12345',
        f'orders/objects/{H40}:12:5',
        f'octo-org/widget-action@{H40}:12',
        f'static/js/main.{H16}.chunk.js#L12',
        f'static/js/main.{H16}.chunk.js:L12',
        f'static/js/main.{H16}.chunk.js:1:2:3',
        f'static/js/main.{H16}.chunk.js:1:2-3',
        f'static/js/main.{H16}.chunk.js:١٢',
        f'src/Components/main.{H16}.chunk.js:1.20345',
        f'src/Components/main.{H16}.chunk.js:1-2-3',
    ],
    ids=[
        'random value with a dot and no slash',
        'no extension before the reference',
        'reference pinned to a commit',
        'anchor',
        'letter before the line',
        'third number',
        'range after a column',
        'digits outside ASCII',
        'dot between line and column',
        'second dash',
    ],
)
def test_a_value_that_is_no_such_path_and_reference_is_still_reported(value: str) -> None:
    assert found(f'see {value} now') == [value]


def test_a_login_with_a_numeric_password_and_no_slash_is_read_as_before() -> None:
    rules = Redactor(default_rules())

    assert rules.redact('login: ops.deploy:48151623') == 'login: ops.deploy:[redacted password 1]'
    assert rules.redact('creds admin.local:12345') == 'creds admin.local:12345'
