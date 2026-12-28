"""Tests of the LaunchDarkly SDK key shape of the built-in table.

A key is `sdk-` followed by a uuid in lowercase. No letter, digit, `_` or `-` stands before the prefix, and the key ends at
a blank, a period, a comma, a closing bracket, a colon or a quote, never before a letter, a digit, `_`, `+`, `/`, `=` or
`-`. A mobile key, `mob-` followed by a uuid, has no shape in the table. Every key here is joined from its prefix and a
uuid drawn at run time.
"""

import random
import uuid

import pytest

from secret_redactor import Kind
from secret_redactor.stages import TokenShapes

U = str(uuid.UUID(int=random.Random(20261226).getrandbits(128)))
"""A made-up lowercase uuid."""
SDK = 'sdk' + '-'
MOB = 'mob' + '-'


def spans(text: str) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in TokenShapes().detect(text)]


def test_a_key_in_prose_is_found_whole_as_an_api_key() -> None:
    key = SDK + U
    assert spans(f'use {key} now') == [(key, Kind.API_KEY)]


@pytest.mark.parametrize('line', ['use {k} now', 'config("{k}")', 'LD_MOBILE_KEY={k}'], ids=['prose', 'code', 'name'])
def test_a_mobile_key_is_no_match(line: str) -> None:
    assert spans(line.format(k=MOB + U)) == []


@pytest.mark.parametrize('line', ['{k}.', '{k},', '({k})', '"{k}"', '{k}:'])
def test_a_key_ends_at_the_uuid_before_a_closing_mark(line: str) -> None:
    key = SDK + U
    assert spans(line.format(k=key)) == [(key, Kind.API_KEY)]


def test_a_key_inside_a_path_is_found_alone() -> None:
    key = SDK + U
    assert spans(f'see keys/{key}.txt here') == [(key, Kind.API_KEY)]


@pytest.mark.parametrize(
    'line',
    ['x{k}', '_{k}', '7{k}', '{k}-x', '{k}_x', '{k}=', '{k}+', '{k}/x'],
    ids=['letter before', 'underscore before', 'digit before', 'dash after', 'underscore after', 'equals', 'plus', 'slash'],
)
def test_a_key_glued_to_more_text_is_no_match(line: str) -> None:
    assert spans(f'use {line.format(k=SDK + U)} now') == []


def test_a_uuid_in_capitals_is_no_match() -> None:
    assert spans(f'use {SDK}{U.upper()} now') == []


def test_a_stand_in_after_the_prefix_is_not_reported() -> None:
    zeros = '-'.join('0' * length for length in (8, 4, 4, 4, 12))
    assert spans(f'use {SDK}{zeros} now') == []
