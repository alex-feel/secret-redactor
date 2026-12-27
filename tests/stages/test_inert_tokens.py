"""Tests of the end of an inert token right after a naming word, where the search for a value after a separator starts."""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import Keywords
from secret_redactor.stages._inert_tokens import inert_token_end
from secret_redactor.stages._text import TextView

VALUE = synth.random_string(random.Random(20261225), synth.ALNUM, 14)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('[REDACTED:password] --verbose', 19),
        ('$env:DB_PASSWORD.', 16),
        ('[REDACTED] rest', 10),
        ('%DB_PASS%: x', 9),
        (f'{VALUE} rest', None),
        ('${DB_PASSWORD:-x}', None),
        ('$${DB_PASSWORD:-x}', None),
        ('***: x', None),
        ('****= x', None),
        ('xxx: x', None),
        ('XXX= x', None),
        ('********: x', None),
    ],
)
def test_the_end_of_an_inert_token_is_where_the_search_starts(text: str, expected: int | None) -> None:
    assert inert_token_end(TextView(text), 0, min_length=8) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('deploy --password [REDACTED:password] --verbose', 'deploy --password [REDACTED:password] --verbose'),
        ('Use the password $env:DB_PASSWORD.', 'Use the password $env:DB_PASSWORD.'),
        (f'password [REDACTED:password]: {VALUE}', 'password [REDACTED:password]: [redacted password 1]'),
        (f'password [REDACTED]: {VALUE}', 'password [REDACTED]: [redacted password 1]'),
        (f'password %DB_PASS%: {VALUE}', 'password %DB_PASS%: [redacted password 1]'),
        (f'--password $DB_PASS PGPASSWORD={VALUE}', '--password $DB_PASS PGPASSWORD=[redacted password 1]'),
        (f'password $env:USERNAME = {VALUE}', 'password $env:USERNAME = [redacted password 1]'),
        (f'Use the password ${{DB_PASSWORD:-{VALUE}}} here.', 'Use the password ${DB_PASSWORD:[redacted password 1] here.'),
        (f'password ***: {VALUE}', 'password ***: [redacted password 1]'),
        (f'password ****: {VALUE}', 'password ****: [redacted password 1]'),
        (f'password ***= {VALUE}', 'password ***= [redacted password 1]'),
        (f'password ****= {VALUE}', 'password ****= [redacted password 1]'),
        (f'password xxx: {VALUE}', 'password xxx: [redacted password 1]'),
        (f'password ********: {VALUE}', 'password ********: [redacted password 1]'),
    ],
)
def test_keywords_reads_past_an_inert_token_after_a_naming_word(text: str, expected: str) -> None:
    spans = Keywords().detect(text)
    numbers: dict[str, int] = {}
    out = text
    for span in sorted(spans, key=lambda span: span.start, reverse=True):
        number = numbers.setdefault(span.kind, len(numbers) + 1)
        out = f'{out[: span.start]}[redacted {span.kind} {number}]{out[span.end :]}'

    assert out == expected
