"""Tests of the allowlist marking the value of a public verification record."""

import random
from collections.abc import Callable

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import TokenShape
from secret_redactor.stages import default_rules
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

RECORD = 'verification record'
NAME = 'example-site-verification'
SECRET_WORD = 'sec' + 'ret'
ENTROPY = Entropy()


def drawn(seed: int, length: int, alphabet: str = synth.ALNUM) -> str:
    return synth.random_string(random.Random(seed), alphabet, length)


def first_value(length: int, holds: Callable[[str], bool], seeds: range = range(400)) -> str:
    """Return the first seeded value of letters and digits for which a premise holds.

    Returns:
        The value.

    Raises:
        AssertionError: When no seed gives such a value.
    """
    for seed in seeds:
        value = drawn(seed, length)
        if holds(value):
            return value
    raise AssertionError('no seeded value holds the premise')


def reported(stage: Entropy | Keywords, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


V28 = drawn(11, 28)
V15 = drawn(12, 15)
V14 = drawn(13, 14)
HEX64 = synth.make_hex(random.Random(14), 64)
HOST = 'app.example.com'

RECORD_FORMS = [
    '{n}={v}',
    '{n} = {v}',
    '{n}: {v}',
    '{n} := {v}',
    '{n}:={v}',
    '"{n}": "{v}"',
    "'{n}': {v}",
    '--{n}={v}',
    '"{n}={v}"',
    '{n}="{v}"',
    "{n}='{v}'",
    '{n}=`{v}`',
    'Add {n}={v}.',
    '<!-- note -->{n}={v}',
]

OUTER_FORMS = [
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
]


@pytest.mark.parametrize('form', RECORD_FORMS)
def test_the_value_of_a_record_is_marked_and_its_name_is_not(form: str) -> None:
    assert marked(form.format(n=NAME, v=V28)) == [(V28, RECORD)]


@pytest.mark.parametrize('form', OUTER_FORMS)
def test_a_record_inside_the_value_of_another_assignment_is_marked_alone(form: str) -> None:
    assert marked(form.format(n=NAME, v=V28)) == [(V28, RECORD)]


def test_a_record_behind_a_markdown_link_the_outer_value_opens_with_is_marked() -> None:
    text = f'Docs: [notes](docs/build.md){NAME}={V28}'

    assert (V28, RECORD) in marked(text)
    assert ('docs/build.md', 'link target') in marked(text)


def test_a_record_of_the_minimum_length_is_marked_and_a_shorter_one_is_not() -> None:
    assert marked(f'{NAME}={V15}') == [(V15, RECORD)]
    assert marked(f'{NAME}={V14}') == []


def test_a_host_name_and_its_comma_are_marked_with_a_record_written_in_one_piece() -> None:
    value = f'app.example.com,{drawn(15, 20)}'

    assert marked(f'acme-domain-verify={value}') == [(value, RECORD)]


def test_a_record_with_a_host_name_written_apart_stays_unmarked_where_the_entropy_rule_reports_it() -> None:
    run = first_value(20, lambda run: reported(ENTROPY, f'acme-domain-verify: {HOST},{run}') == [f'{HOST},{run}'])
    text = f'acme-domain-verify: {HOST},{run}'

    assert marked(text) == []
    assert marked(f'acme-domain-verify={HOST},{run}') == [(f'{HOST},{run}', RECORD)]


@pytest.mark.parametrize('form', ['{n}: {v}', '{{"{n}": "{v}"}}'])
def test_a_record_written_apart_stays_unmarked_where_the_entropy_rule_reports_its_value(form: str) -> None:
    value = first_value(43, lambda value: reported(ENTROPY, form.format(n=NAME, v=value)) == [value])

    assert marked(form.format(n=NAME, v=value)) == []
    assert marked(f'{NAME}={value}') == [(value, RECORD)]


@pytest.mark.parametrize(
    'text',
    [
        f'<!-- {NAME}={V28} -->',
        f'<!-- note\n{NAME}: {V28}\n-->',
        f'{NAME}={V14}',
        f'acme-domain-verify=localhost,{V28}',
        f'{NAME}={V28[:10]}.{V28[10:20]}.{V28[20:]}',
        f'token-site-verification={V28}',
        f'password: {NAME}={V28}',
        f'DB_PASS: {NAME}={V28}',
        f'{{"password": "{NAME}={V28}"}}',
        f'DB_PASS: {NAME}: {V28}',
    ],
)
def test_what_is_no_record_stays_unmarked(text: str) -> None:
    assert marked(text) == []


def test_a_name_the_stage_is_given_as_an_identifier_word_names_a_secret_around_a_record() -> None:
    text = f'kennwort: {NAME}={V28}'
    identifier = Allowlist(naming_words=NamingWords.builtin().merged(NamingWords(identifiers={'password': ['kennwort']})))
    form_only = Allowlist(naming_words=NamingWords.builtin().merged(NamingWords(kinds={'password': ['kennwort']})))

    assert marked(text, identifier) == []
    assert marked(text) == [(V28, RECORD)]
    assert marked(f'DB_PASS: b: {NAME}={V28}', identifier) == [(V28, RECORD)]
    assert marked(text, form_only) == []
    assert any(V28 in value for value in reported(Keywords(naming_words=form_only.naming_words), text))


def test_a_record_value_a_token_shape_matches_stays_unmarked() -> None:
    value = 'acmeq' + drawn(16, 23, synth.LOWER_ALNUM)
    shape = TokenShape(id='acme-record', pattern=r'acmeq[a-z0-9]{23}', kind='api key')

    assert marked(f'{NAME}={value}', Allowlist(token_shapes=[shape])) == []
    assert marked(f'{NAME}={value}') == [(value, RECORD)]


def test_a_record_after_a_naming_word_stays_unmarked() -> None:
    text = f'the password is {NAME}={V28}'

    assert marked(text) == []
    assert any(V28 in value for value in reported(Keywords(), text))


def header_line(header: str) -> str:
    return f'Send `{header}`, `{NAME}={V28}` with it.'


def test_a_record_right_after_a_credential_value_that_holds_a_naming_word_stays_unmarked() -> None:
    text = header_line(f'X-API-Key: my-{SECRET_WORD}-9x')

    assert not any(V28 in value for value in reported(Keywords(), text))
    assert not any(V28 in value for value, _ in marked(text))


@pytest.mark.parametrize('header', ['X-API-Key: k29dj2x7', 'X-Request-Id: abc'])
def test_a_record_after_a_header_value_without_a_naming_word_is_marked(header: str) -> None:
    assert (V28, RECORD) in marked(header_line(header))


HEX_RECORD_FORMS = ['{n}={v}', '{n}: {v}', '{n} = {v}', '"{n}": "{v}"']


@pytest.mark.parametrize('form', HEX_RECORD_FORMS)
def test_a_record_value_that_is_a_hex_id_shown_elsewhere_is_marked_once_as_a_record(form: str) -> None:
    text = form.format(n=NAME, v=HEX64) + f'\nsee https://example.com/v/{HEX64}'
    start = text.index(HEX64)

    spans = Allowlist().detect(text)

    assert [span.kind for span in spans if span.start < start + 64 and start < span.end] == [RECORD]
    assert [(span.start, span.end) for span in spans if span.kind == RECORD] == [(start, start + 64)]


@pytest.mark.parametrize('form', HEX_RECORD_FORMS)
def test_a_record_value_that_is_a_uuid_is_marked_once_as_a_record(form: str) -> None:
    uuid = '123e4567-e89b-12d3-a456-426614174000'

    assert marked(form.format(n=NAME, v=uuid)) == [(uuid, RECORD)]


@pytest.mark.parametrize('form', HEX_RECORD_FORMS)
def test_a_record_mark_shows_no_assigned_hex_id(form: str) -> None:
    text = form.format(n=NAME, v=HEX64) + f'\nbuild_id={HEX64}'

    assert marked(text) == [(HEX64, RECORD)]


def test_a_marker_comment_whose_label_is_a_record_name_holds_no_record() -> None:
    marker = f'site-verification:{HEX64}'

    assert marked(f'<!-- {marker} -->') == [(marker, 'comment marker')]


def test_an_assigned_record_value_shown_as_the_id_of_a_marker_comment_is_marked_once_as_a_record() -> None:
    text = f'<!-- site-verification:{HEX64} -->\nsite-verification={HEX64}'
    start = text.rindex(HEX64)

    spans = Allowlist().detect(text)

    assert [span.kind for span in spans if span.start < start + 64 and start < span.end] == [RECORD]
    assert [span.kind for span in spans if span.end <= start] == ['comment marker']


# no rule reports a marked character, and a record no rule reports is marked whole

RECORD_NAMES = ('example-site-verification', 'ACME_DOMAIN_VERIFICATION', 'acmeDomainVerify', 'site-verification')
RULE_NAMES = ('DB_PASSWORD', 'api-key', 'token', 'site-verification-token', 'session', 'build_id', 'Docs')
FORMS = (
    '{n}={v}',
    '{n} = {v}',
    '{n}: {v}',
    '{n} := {v}',
    '"{n}": "{v}"',
    '--{n}={v}',
    '"{n}={v}"',
    'Value: {n}={v}',
    'see {n}={v}.',
)
HOSTS = ('app.example.com', 'a-b.example.org', 'localhost', 'app_1.example.net')
VALUE_ALPHABET = synth.ALNUM + '_-'
RULES = default_rules()
ALLOWLIST = Allowlist()


def record_line(seed: int) -> tuple[str, str | None]:
    """Draw an assignment under a record name or a name a rule reads, with a neighbor after `;` in some draws.

    Returns:
        The line, and the record value it holds when the line is one record and nothing else.
    """
    rng = random.Random(seed)
    name = rng.choice(RECORD_NAMES + RULE_NAMES)
    run = synth.random_string(rng, VALUE_ALPHABET, rng.randint(10, 48))
    host = rng.choice(HOSTS) if rng.random() < 0.25 else None
    value = run if host is None else f'{host},{run}'
    text = rng.choice(FORMS).format(n=name, v=value)
    if rng.random() < 0.3:
        neighbor = synth.random_string(rng, VALUE_ALPHABET, rng.randint(10, 48))
        text += f';{rng.choice(RULE_NAMES + RECORD_NAMES)}={neighbor}'
        return text, None
    record = name in RECORD_NAMES and len(run) >= 15 and host not in {'localhost', 'app_1.example.net'}
    return text, value if record else None


@settings(max_examples=300, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_a_marked_character_and_a_record_no_rule_reports_is_marked_whole(seed: int) -> None:
    text, value = record_line(seed)
    by_rules = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marks = marked_characters(text, ALLOWLIST)

    assert marks.isdisjoint(by_rules), text
    if value is not None:
        start = text.index(value, text.index('=' if '=' in text else ':'))
        inside = set(range(start, start + len(value)))
        if inside.isdisjoint(by_rules):
            assert (value, RECORD) in marked(text, ALLOWLIST), text
        else:
            assert inside.isdisjoint(marks), text
