"""Tests that every rule stage that reaches the inert test reads the mark kinds of its own `mark_kind_words` setting."""

import random
from typing import Protocol
from typing import runtime_checkable

import pytest

from benchmark import synth
from secret_redactor._types import Span
from secret_redactor.stages import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import LonePasswords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules

MARK = '[REDACTED:password]'


@runtime_checkable
class ReadsMarkKinds(Protocol):
    mark_kind_words: frozenset[str]


def texts_of(text: str, spans: list[Span]) -> list[str]:
    return [text[span.start : span.end] for span in spans]


@pytest.mark.parametrize(
    ('stage_type', 'text'),
    [
        (KeyValues, f'PASSWORD={MARK}'),
        (UrlCredentials, f'https://admin:{MARK}@db.example.com/app'),
        (AuthHeaders, f'Authorization: Bearer {MARK}'),
        (Keywords, f'Use the password {MARK} for the staging host.'),
    ],
)
def test_a_stage_reports_a_mark_whose_kind_its_words_do_not_hold(
    stage_type: type[KeyValues | UrlCredentials | AuthHeaders | Keywords], text: str
) -> None:
    assert texts_of(text, stage_type(mark_kind_words=()).detect(text)) == [MARK]
    assert stage_type().detect(text) == []


def made_up_shape(body: str) -> TokenShape:
    return TokenShape(id='made-up', pattern=f'zq9-(?P<body>{body})', kind='token', prefixes=('zq9-',))


def test_token_shapes_read_the_mark_kinds_of_their_own_setting() -> None:
    text = f'id zq9-{MARK} end'
    shapes = [made_up_shape(r'\S+')]

    assert texts_of(text, TokenShapes(shapes, mark_kind_words=()).detect(text)) == [f'zq9-{MARK}']
    assert TokenShapes(shapes).detect(text) == []


RNG = random.Random(20261226)


def random_word() -> str:
    return synth.random_string(RNG, 'abcdefghijklmnopqrstuvwxyz0123456789', 12)


@pytest.mark.parametrize('stage_type', [Entropy, PasswordShapes])
def test_a_candidate_stage_leaves_a_star_mark_whose_kind_its_words_hold(stage_type: type[Entropy | PasswordShapes]) -> None:
    first, second = random_word(), random_word()
    mark = f'**REDACTED:{first}-{second}**'
    text = f'value {mark} here'

    assert texts_of(text, stage_type().detect(text)) == [mark]
    assert stage_type(mark_kind_words=DEFAULT_MARK_KIND_WORDS | {first, second}).detect(text) == []


def test_lone_passwords_leave_a_star_mark_whose_kind_their_words_hold() -> None:
    first, second = random_word(), random_word()
    mark = f'**REDACTED:{first}-{second}**'
    text = f'admin@example.com\n`{mark}`'

    assert texts_of(text, LonePasswords().detect(text)) == [mark]
    assert LonePasswords(mark_kind_words=DEFAULT_MARK_KIND_WORDS | {first, second}).detect(text) == []


def test_lone_passwords_leave_a_star_mark_alone_on_its_line_whose_kind_their_words_hold() -> None:
    first, second = random_word(), random_word()
    mark = f'**REDACTED:{first}-{second}**'
    text = f'admin@example.com\n{mark}'

    assert texts_of(text, LonePasswords().detect(text)) == [mark]
    assert LonePasswords(mark_kind_words=DEFAULT_MARK_KIND_WORDS | {first, second}).detect(text) == []


def test_key_values_read_the_mark_kinds_of_their_own_setting_in_call_arguments() -> None:
    text = f'token = fetch("{MARK}")'

    assert texts_of(text, KeyValues(mark_kind_words=()).argument_spans(text)) == [MARK]
    assert KeyValues().argument_spans(text) == []


@pytest.mark.parametrize(('stage_type', 'length'), [(KeyValues, 16), (Keywords, 16), (Entropy, 34)])
def test_a_stage_cuts_a_field_whose_mark_kind_its_words_hold_out_of_a_field_run(
    stage_type: type[KeyValues | Keywords | Entropy], length: int
) -> None:
    value = 'K' + synth.random_string(RNG, synth.ALNUM, length) + '7'
    mark = f'[REDACTED:{random_word()}]'
    text = f'user=bob&secret={value}&scope=read&id={mark}'

    assert texts_of(text, stage_type().detect(text)) == [value, mark]
    assert texts_of(text, stage_type(mark_kind_words=DEFAULT_MARK_KIND_WORDS | {mark[10:-1]}).detect(text)) == [value]


def test_the_allowlist_gives_its_mark_kinds_to_the_stages_it_builds() -> None:
    text = 'see https://example.com/files/zq9-**REDACTED:password**/readme for details'
    shapes = [made_up_shape(r'[^\s/]+')]

    marked = texts_of(text, Allowlist(token_shapes=shapes, mark_kind_words=()).detect(text))
    whole = texts_of(text, Allowlist(token_shapes=shapes).detect(text))

    assert marked == ['https://example.com/files/', '/readme']
    assert whole == ['https://example.com/files/zq9-**REDACTED:password**/readme']


@pytest.mark.parametrize(
    'stage_type',
    [TokenShapes, UrlCredentials, AuthHeaders, KeyValues, Keywords, Entropy, LonePasswords, PasswordShapes, Allowlist],
)
def test_each_stage_exposes_its_checked_mark_kinds(stage_type: type) -> None:
    assert stage_type().mark_kind_words == DEFAULT_MARK_KIND_WORDS
    assert stage_type(mark_kind_words=['MyTool']).mark_kind_words == frozenset({'mytool'})


def test_the_default_rules_hand_their_mark_kinds_to_every_stage_that_reads_them() -> None:
    stages = default_rules(mark_kind_words=['mytool'])
    reading = [stage for stage in stages if isinstance(stage, ReadsMarkKinds)]

    assert [stage.name for stage in reading] == [
        'token-shapes',
        'url-credentials',
        'auth-headers',
        'key-values',
        'keywords',
        'entropy',
        'lone-passwords',
    ]
    assert all(stage.mark_kind_words == frozenset({'mytool'}) for stage in reading if isinstance(stage, ReadsMarkKinds))
