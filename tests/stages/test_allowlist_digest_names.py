"""Tests of the allowlist mark on a hex value assigned under a name that says it is a digest."""

import functools
import importlib
import time
from collections.abc import Callable
from unittest import mock

import pytest

from secret_redactor.stages import Allowlist
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from tests.stages.allowlist_marks import hex_value
from tests.stages.pattern_lint import lint_violations

H32 = hex_value(20261227, 32)
H40 = hex_value(20261228)
H64 = hex_value(20261229, 64)
OTHER = hex_value(20261230)
H39 = hex_value(20261231)[:39]
UUID = '-'.join(hex_value(20261232 + index, length) for index, length in enumerate((8, 4, 4, 4, 12)))
ALLOWLIST = Allowlist()
RULES = default_rules()

MARKED = [
    f'head_sha: {H40}',
    f'sha256 = "{H64}"',
    f'SOURCE_REVISION={H40}',
    f'git_commit: {H40}',
    f'Commit: {H40}',
    f'COMMIT={H40}',
    f'md5_digest = {H32}',
    f'npm notice shasum: {H40}',
    f'rev: {H40}',
    f'{{"version": "{H32}"}}',
    f'the checksum: `{H64}` matched',
    f'ETag: {H32}',
    f'md5={H32}',
    f'Etag: {H32}',
    f'fileETag: {H32}',
    f'content_md5: {H32}',
    f'commit_hash: {H40}',
    f'info_hash={H40}',
    f'"blockHash": "{H64}"',
    f'x-amz-content-sha256: {H64}',
    f'GET /hooks/run?sha={H40}',
    f'license_digest: {H64}',
    f'pin_sha1: {H40}',
    f'session_digest: {H64}',
    f'Response: sha256={H64}',
    f'{{"body": "sha256={H64}"}}',
    f'hash: {H64}',
    f'auth_date: 1700000000\n\nhash: {H64}',
    f'my_auth_date: 1700000000\nhash: {H64}',
    f"request.set('X-Hub-Signature-256', 'sha256={H64}')",
    f'{{"signature": {{"sha256": "{H64}"}}}}',
    f'signature:\n  sha256: {H64}',
    f'authDate: 1700000000\nhash: {H64}',
    f'Auth_Date: 1700000000\nhash: {H64}',
    f'site-challenge={H40} at https://app.example.com/.well-known/site-challenge/{H40}',
]
"""Lines whose first made-up hex value is marked as a hex id, and no other value."""

UNMARKED = [
    f'fingerprint: {H40}',
    f'build_id = {H40}',
    f'tag: {H32}',
    f'file_etag: {H32}',
    f'commit_id: {H40}',
    f'api_hash: {H32}',
    f'app_hash: {H64}',
    f'user_hash: {H64}',
    f'signatureDigest: {H64}',
    f'user_sha: {H40}',
    f'webhook_sha = {H40}',
    f'key_sha256: {H64}',
    f'login_sha256: {H64}',
    f'secret_sha: {H40}',
    f'token_digest = {H64}',
    f'password_sha1: {H40}',
    f'DB_PASSWORD: sha256={H64}',
    f'X-Hub-Signature-256: sha256={H64}',
    f'curl -H "X-Hub-Signature: sha1={H40}" https://hooks.example.com/run',
    f'{{"X-Hub-Signature-256": "sha256={H64}"}}',
    f"headers['X-Hub-Signature-256'] = 'sha256={H64}'",
    f'signature: sha256={H64}',
    f'X-Hub-Signature-256:sha256={H64}',
    f'X-Hub-Signature-256 = sha256={H64}',
    f"'X-Hub-Signature-256' => 'sha256={H64}'",
    'signature_' + 'x' * 125 + f': sha256={H64}',
    f'query_id=AAE1&user=%7B%7D&auth_date=1700000000&hash={H64}',
    f'{{"auth_date": 1700000000, "hash": "{H64}"}}',
    f'auth_date: 1700000000\nhash: {H64}',
    f'<!-- sha256: {H64} -->',
    f'head_sha: {H39}',
    f'(set COMMIT={UUID}). next',
    f'"commit": "{UUID}"',
]
"""Lines with no hex id mark."""


def hex_ids(text: str, stage: Allowlist = ALLOWLIST) -> list[tuple[int, int]]:
    return [(span.start, span.end) for span in stage.detect(text) if span.kind == 'hex id']


def first(text: str, value: str) -> tuple[int, int]:
    start = text.index(value)
    return (start, start + len(value))


def value_of(line: str) -> str:
    return next(value for value in (H64, H40, H32) if value in line)


@pytest.mark.parametrize('line', MARKED)
def test_a_hex_value_under_a_digest_name_is_a_hex_id(line: str) -> None:
    assert hex_ids(line) == [first(line, value_of(line))]


@pytest.mark.parametrize('line', UNMARKED)
def test_a_hex_value_under_any_other_name_or_label_is_no_hex_id(line: str) -> None:
    assert hex_ids(line) == []


@pytest.mark.parametrize(
    'text',
    [
        f'query_id=AAE1&auth_date=1700000000&hash={H64}',
        f'{{"auth_date": 1700000000, "hash": "{H64}"}}',
        f'auth_date: 1700000000\nhash: {H64}',
        f'auth_date: 1700000000\n  \t\nhash: {H64}\n',
    ],
)
def test_a_lone_hash_marks_only_outside_the_group_of_its_proof_field(text: str) -> None:
    expected = [first(text, H64)] if '\n\n' in text.replace(' ', '').replace('\t', '') else []

    assert hex_ids(text) == expected


def test_a_lone_hash_in_a_query_run_without_a_proof_field_is_marked_unless_a_rule_reports_it() -> None:
    outcomes = set()
    for seed in range(40):
        value = hex_value(seed, 64)
        text = f'page=2&hash={value}'
        place = first(text, value)
        reported = any(f.start <= place[0] and place[1] <= f.end for stage in RULES for f in stage.detect(text))
        outcomes.add((reported, hex_ids(text) == [place]))

    assert outcomes == {(False, True), (True, False)}


def test_a_digest_mark_shows_no_other_copy_of_the_id() -> None:
    text = f'head_sha: {H40}\nbuild = {H40}'

    assert hex_ids(text) == [first(text, H40)]


def test_a_url_that_shows_the_id_frees_both_assigned_copies() -> None:
    text = f'head_sha: {H40}\nbuild = {H40}\nsee https://git.example.com/team/app/commit/{H40}'
    build = text.index(f'build = {H40}') + len('build = ')

    assert hex_ids(text) == [first(text, H40), (build, build + len(H40))]


def test_a_copy_under_a_secret_name_stays_unmarked() -> None:
    text = f'head_sha: {H40}\npassword = {H40}'

    assert hex_ids(text) == [first(text, H40)]


def test_a_plain_copy_of_another_value_is_left_as_today() -> None:
    text = f'BUILD={H40}\nCOMMIT={OTHER}'

    assert hex_ids(text) == [first(text, OTHER)]


@functools.cache
def own_allowlist() -> Allowlist:
    own = NamingWords(digests={'words': ['fingerprint'], 'material': ['license']})
    return Allowlist(naming_words=NamingWords.builtin().merged(own))


@pytest.mark.parametrize(
    ('line', 'marked'),
    [(f'fingerprint: {H40}', True), (f'license_digest: {H64}', False), (f'head_sha: {H40}', True)],
)
def test_a_caller_extends_the_digest_words(line: str, marked: bool) -> None:
    assert hex_ids(line, own_allowlist()) == ([first(line, value_of(line))] if marked else [])


def test_naming_words_without_digest_words_mark_no_digest() -> None:
    stage = Allowlist(naming_words=NamingWords(kinds={'password': ['password']}))

    assert hex_ids(f'head_sha: {H40}', stage) == []


@pytest.mark.parametrize(
    ('text', 'readings'),
    [
        ('the build passed on the second try', 1),
        (f'head_sha: {H40}', 1),
        (f'head_sha: {H40}\nbuild = {H40}', 1),
        (f'head_sha: {H40}\nbuild = {H40}\nsee https://git.example.com/team/app/commit/{H40}', 2),
    ],
)
def test_the_stage_reads_a_text_twice_only_when_a_further_id_is_shown(
    text: str, readings: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    spans = mock.create_autospec(Allowlist._spans, side_effect=Allowlist._spans)
    monkeypatch.setattr(Allowlist, '_spans', spans)
    Allowlist().detect(text)

    assert spans.mock.call_count == readings


MEGABYTE = 1 << 20


def test_a_label_of_a_megabyte_is_read_whole() -> None:
    text = 'signature_' + 'x' * MEGABYTE + f': sha256={H64}'

    assert hex_ids(text) == []


SLOWDOWN = 5
"""How many times longer a digest text may take than its twin under a name no list takes."""


def fewest_seconds(read: Callable[[str], object], text: str) -> float:
    """Return the fewest seconds of three readings of a text, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


def repeated(piece: str, size: int) -> str:
    return piece * (size // len(piece))


@pytest.mark.parametrize(
    ('text', 'marks'),
    [
        ('x' * 20_000 + f' head_sha={H40}', 1),
        (repeated(f'X-Hub-Signature-256: sha256={H64} ', 100_000), 0),
        (repeated(f'Response: sha256={H64} ', 100_000), None),
    ],
    ids=['letters', 'material labels', 'plain labels'],
)
def test_the_label_reading_takes_about_as_long_as_a_text_without_a_digest_name(text: str, marks: int | None) -> None:
    twin = text.replace('head_sha=', 'build_ref=').replace('sha256=', 'build_ref=')
    found = len(hex_ids(text))

    assert found == (text.count(H64) if marks is None else marks)
    assert fewest_seconds(ALLOWLIST.detect, text) < SLOWDOWN * fewest_seconds(ALLOWLIST.detect, twin)


def test_the_proof_pattern_of_the_built_in_words_passes_the_shape_lint() -> None:
    digest_names = importlib.import_module('secret_redactor.stages._digest_names')

    pattern = digest_names._proof_field(NamingWords.builtin().digests.proof)

    assert pattern is not None
    assert lint_violations(pattern.pattern) == []
