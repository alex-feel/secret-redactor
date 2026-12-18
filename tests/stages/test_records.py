"""Tests of how the public verification records of a text are read."""

import random
import time

import pytest

from benchmark import synth
from secret_redactor.stages import NamingWords
from secret_redactor.stages._records import holding_tokens
from secret_redactor.stages._records import one_piece
from secret_redactor.stages._records import verification_records
from secret_redactor.stages._text import TextView

WORDS = NamingWords.builtin()
NAME = 'example-site-verification'


def value(seed: int, length: int, alphabet: str = synth.ALNUM) -> str:
    return synth.random_string(random.Random(seed), alphabet, length)


V28 = value(1, 28)
V15 = value(2, 15)
V14 = value(3, 14)
RUN = value(4, 20, synth.ALNUM + '_-')


def records(text: str, words: NamingWords = WORDS) -> list[tuple[str, str]]:
    return [(text[slice(*record.name)], text[slice(*record.value)]) for record in verification_records(TextView(text), words)]


def pieces(text: str) -> list[tuple[str, str]]:
    view = TextView(text)
    return [
        (text[slice(*record.name)], text[slice(*record.value)])
        for record in one_piece(view, verification_records(view, WORDS))
    ]


@pytest.mark.parametrize(
    'form',
    [
        '{n}={v}',
        '{n} = {v}',
        '{n}: {v}',
        '{n} := {v}',
        '{n}:={v}',
        '"{n}": "{v}"',
        "'{n}': {v}",
        '--{n}={v}',
        '"{n}={v}"',
        'TXT "{n}={v}"',
        '{n}="{v}"',
        "{n}='{v}'",
        '{n}=`{v}`',
    ],
)
def test_each_assignment_form_holds_a_record(form: str) -> None:
    assert records(form.format(n=NAME, v=V28)) == [(NAME, V28)]


@pytest.mark.parametrize(
    'name',
    [
        'site-verification',
        'EXAMPLE_SITE_VERIFICATION',
        'exampleSiteVerification',
        'acme-domain-verification',
        'acme-domain-verify',
    ],
)
def test_each_name_ending_in_a_builtin_ending_is_a_record_name(name: str) -> None:
    assert records(f'{name}={V28}') == [(name, V28)]


def test_a_value_of_exactly_the_minimum_is_a_record_and_one_shorter_is_none() -> None:
    assert records(f'{NAME}={V15}') == [(NAME, V15)]
    assert records(f'{NAME}={V14}') == []


def test_a_value_of_letters_digits_underscores_and_hyphens_is_a_record() -> None:
    assert records(f'{NAME}={RUN}') == [(NAME, RUN)]


def test_a_host_name_and_a_comma_count_with_the_value_but_not_toward_its_minimum() -> None:
    assert records(f'acme-domain-verify=app.example.com,{V15}') == [('acme-domain-verify', f'app.example.com,{V15}')]
    assert records(f'acme-domain-verify=app.example.com,{V14}') == []


@pytest.mark.parametrize('host', ['app.example.com', 'a-b.example.org', '-a.example.net', 'example.com-', 'a.b.c.example.com'])
def test_a_host_name_of_two_or_more_labels_before_the_comma_is_part_of_the_value(host: str) -> None:
    assert records(f'acme-domain-verify={host},{V28}') == [('acme-domain-verify', f'{host},{V28}')]


@pytest.mark.parametrize(
    'host', ['localhost', 'app..example.com', '.example.com', 'app_1.example.com', 'app.exämple.com', 'example.']
)
def test_a_value_before_a_comma_that_is_no_host_name_holds_no_record(host: str) -> None:
    assert records(f'acme-domain-verify={host},{V28}') == []


@pytest.mark.parametrize(
    'tail',
    [
        f'{V28[:14]},{V28[14:]}',
        f'{V28},session={V28}',
        f'{V28[:10]}.{V28[10:20]}.{V28[20:]}',
        f'{V28[:14]}+{V28[14:]}',
        f'{V28[:14]}/{V28[14:]}',
        f'{V28[:14]}={V28[14:]}',
        f'{V28[:14]};{V28[14:]}',
        f'app.example.com,{V28},{V28}',
    ],
)
def test_a_value_with_any_other_character_holds_no_record(tail: str) -> None:
    assert records(f'{NAME}={tail}') == []


def test_a_blank_inside_a_quoted_value_holds_no_record() -> None:
    assert records(f'{NAME}="{V28[:14]} {V28[14:]}"') == []


@pytest.mark.parametrize(
    ('template', 'kept'), [('{n}={v}.', True), ('{n}={v},', True), ('(set {n}={v}).', True), ('{n}={v})).', False)]
)
def test_the_punctuation_a_sentence_puts_after_a_value_is_left_out(template: str, kept: bool) -> None:
    assert records(template.format(n=NAME, v=V28)) == ([(NAME, V28)] if kept else [])


def test_a_quoted_value_is_the_quoted_text_whole() -> None:
    assert records(f'{NAME}="{V28}."') == []


@pytest.mark.parametrize(
    'text',
    [
        f'<!-- {NAME}={V28} -->',
        f'<!-- note\n{NAME}={V28}\n-->',
        f'<!-- a {NAME}: {V28} -->',
    ],
)
def test_an_assignment_inside_an_html_comment_holds_no_record(text: str) -> None:
    assert records(text) == []


@pytest.mark.parametrize('text', [f'<!-- note -->{NAME}={V28}', f'<!-- note --> {NAME}={V28}', f'<!-- left open {NAME}={V28}'])
def test_an_assignment_after_a_closed_comment_or_an_opener_left_open_holds_a_record(text: str) -> None:
    assert records(text) == [(NAME, V28)]


@pytest.mark.parametrize(
    'template',
    [
        'x={n}={v}',
        'Value: {n}={v}',
        '- Value: {n}={v}',
        'Cookie: {n}={v}',
        '{{"content": "{n}={v}"}}',
        '  value: "{n}={v}"',
        '  value: {n}={v}',
        'DB_PASS: b: {n}={v}',
        '{{"DB_PASS": {{"b": "{n}={v}"}}}}',
        '{{"DB_PASS": {{"{n}": "{v}"}}}}',
        'Docs: [notes](docs/build.md){n}={v}',
    ],
)
def test_an_assignment_inside_the_value_of_another_is_a_record(template: str) -> None:
    text = template.format(n=NAME, v=V28)

    found = verification_records(TextView(text), WORDS)

    assert [(text[slice(*record.name)], text[slice(*record.value)]) for record in found] == [(NAME, V28)]
    assert found[0].name[0] == text.index(NAME)
    assert found[0].value == (text.index(V28), text.index(V28) + len(V28))


@pytest.mark.parametrize(
    'template',
    [
        'password: {n}={v}',
        'DB_PASS: {n}={v}',
        '{{"password": "{n}={v}"}}',
        'DB_PASS: x={n}={v}',
        'x=DB_PASS={n}={v}',
        'DB_PASS: {n}: {v}',
        'DB_PASS: {n} = {v}',
        'DB_PASS: {n} := {v}',
        'DB_PASS: "{n}": "{v}"',
    ],
)
def test_an_assignment_whose_name_starts_inside_the_value_of_a_secret_name_holds_no_record(template: str) -> None:
    assert records(template.format(n=NAME, v=V28)) == []


def test_an_assignment_inside_a_url_holds_no_record() -> None:
    assert records(f'Docs: https://example.com/a;{NAME}={V28}') == []


@pytest.mark.parametrize('name', ['token-site-verification', 'password-site-verification', 'site-verification-token'])
def test_a_name_that_names_a_secret_holds_no_record(name: str) -> None:
    assert records(f'{name}={V28}') == []


def test_records_come_sorted_by_name_start() -> None:
    text = f'acme-domain-verify={V28} and {NAME}: {V15}'

    assert records(text) == [('acme-domain-verify', V28), (NAME, V15)]


def test_naming_words_without_record_endings_find_no_record() -> None:
    assert records(f'{NAME}={V28}', NamingWords(identifiers={'password': ['password']})) == []


@pytest.mark.parametrize(
    'form',
    ['{n}={v}', '{n}:={v}', '--{n}={v}', '"{n}={v}"', '{{"content": "{n}={v}"}}', 'Value: {n}={v}', 'x={n}={v}'],
)
def test_one_piece_keeps_a_record_one_token_holds_from_its_name_through_its_value(form: str) -> None:
    assert pieces(form.format(n=NAME, v=V28)) == [(NAME, V28)]


@pytest.mark.parametrize(
    'form',
    ['{n}: {v}', '{n} = {v}', '{n} := {v}', '"{n}": "{v}"', "'{n}': {v}", '{n}="{v}"', "{n}='{v}'", '{n}=`{v}`'],
)
def test_one_piece_drops_a_record_whose_name_and_value_stand_in_separate_tokens(form: str) -> None:
    text = form.format(n=NAME, v=V28)

    assert records(text) == [(NAME, V28)]
    assert pieces(text) == []


def test_many_records_written_in_one_piece_are_read_in_linear_time() -> None:
    text = '\n'.join(f'{NAME}={V15}{index:06d}' for index in range(40_000))
    view = TextView(text)
    found = verification_records(view, WORDS)
    started = time.perf_counter()
    kept = one_piece(view, found)
    tokens = holding_tokens(view, kept)
    assert time.perf_counter() - started < 5
    assert len(kept) == 40_000
    assert len(tokens) == 40_000
