"""Tests of the allowlist mark on a count of model tokens assigned whole under a token-count name."""

import functools
import random
import time

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages import Allowlist
from secret_redactor.stages import KeyValues
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

RULES = default_rules()
TOKEN_COUNT = 'token count'
PLACEHOLDER = '[redacted secret 1]'


def number(length: int, seed: int = 0) -> str:
    """Make a run of digits of the given length that does not start with `0`.

    Returns:
        The digits, drawn from a generator seeded with the length and the seed.
    """
    rng = random.Random(length * 1000 + seed)
    return str(rng.randint(1, 9)) + ''.join(rng.choice('0123456789') for _ in range(length - 1))


N = number(4)
"""A usage figure of four digits."""
SIX = number(6, 1)
"""A value of six digits, long enough for `KeyValues` under a name that names a secret."""


def token_counts(text: str) -> list[str]:
    return [value for value, kind in marked(text) if kind == TOKEN_COUNT]


def digits_unmarked(text: str, digits: str) -> bool:
    start = text.index(digits)
    return not set(range(start, start + len(digits))) & marked_characters(text)


def key_values_reports(text: str, value: str) -> bool:
    return any(text[span.start : span.end].startswith(value) for span in KeyValues().detect(text))


@pytest.mark.parametrize(
    'template',
    [
        'prompt_tokens: {n}',
        'inputTokens: {n}',
        'max-output-tokens: {n}',
        'MAX_TOKENS={n}',
        'usage.total_tokens = {n}',
        'tokens: {n}',
        'max tokens = {n}',
        'token_count: {n}',
        'token-count: {n}',
        'tokenLimit: {n}',
        '--max-tokens={n}',
        '-Dmax.tokens={n}',
        'curl -d max_tokens={n} https://api.example.com/v1/run',
        'cfg.max_tokens={n}',
    ],
)
def test_a_count_under_a_token_count_name_is_marked_in_every_name_form(template: str) -> None:
    text = template.format(n=N)

    assert token_counts(text) == [N], text


@pytest.mark.parametrize(
    'text',
    [
        f'TOKEN_LIMIT={number(5)}',
        f'"candidatesTokenCount": {number(2)},',
    ],
)
def test_a_short_count_under_a_secret_naming_token_count_name_is_marked(text: str) -> None:
    assert len(token_counts(text)) == 1, text


@pytest.mark.parametrize(
    'template',
    [
        'max_tokens={n}',
        'max_tokens = {n}',
        'max_tokens: {n}',
        'max_tokens := {n}',
        '{{"max_tokens": {n}}}',
        '{{"max_tokens": "{n}"}}',
        '"prompt_tokens":{n},',
        "max_tokens: '{n}'",
        'max_tokens=`{n}`',
        'max_tokens: {n} tokens',
        'max_tokens = {n};',
        'max_tokens: {n})',
        'max_tokens: {n}],',
        'max_tokens={n}, temperature=0',
        'max_tokens: {n}, temperature: 0',
        '<add key="MaxTokens" value="{n}" />',
        '<add key="MaxTokens"\n     value="{n}" />',
        '<!-- max_tokens: {n} -->',
        'Body: max_tokens={n}',
        '{{"note": "[run](https://example.com/r/1) max_tokens={n}"}}',
        '(max_tokens={n})',
        '[max_tokens={n}]',
        '(max_tokens: {n})',
        'x;max_tokens={n}',
        'f(temperature=0, max_tokens={n})',
        'client.create(model="m-2", max_tokens={n}, messages=h)',
        '--set=token_limit={n}',
    ],
)
def test_a_count_is_marked_in_every_assignment_form_where_it_stands_apart_from_its_name(template: str) -> None:
    text = template.format(n=N)

    assert token_counts(text) == [N], text


def test_six_digits_in_a_json_field_with_a_blank_before_the_brace_are_marked() -> None:
    text = f'{{"inputTokens": {SIX} }}'

    assert token_counts(text) == [SIX]


def test_both_fields_of_a_yaml_usage_block_are_marked() -> None:
    first, second = number(4, 2), number(3, 3)
    text = f'usage:\n  input_tokens: {first}\n  output_tokens: {second}'

    assert token_counts(text) == [first, second]


@pytest.mark.parametrize('digits', [number(1), number(12), '0', '007'])
def test_one_to_twelve_digits_are_marked(digits: str) -> None:
    assert token_counts(f'max_tokens: {digits}') == [digits]


@pytest.mark.parametrize(
    'template',
    [
        'max_tokens: {long}',
        'max_tokens: -{n}',
        'max_tokens: +{n}',
        'max_tokens: {a}.{b}',
        'max_tokens: {a},{c}',
        'max_tokens: {a}_{c}',
        'max_tokens: {n}k',
        'Set max_tokens = {n}.',
        'max_tokens: {n}. Next',
        'max_tokens: {n}!',
        'max_tokens: {n}:',
        'max_tokens: ({n})',
        'max_tokens: [{n}]',
        '<max_tokens={n}>',
        'max_tokens={n},temperature=0',
        'token: {n}',
        'otpToken: {n}',
        'resetToken={n}',
        'tokenized: {n}',
        'max_tokens_to_sample: {n}',
        'tokensUsed: {n}',
        'maxtokens: {n}',
        'MAXTOKENS={n}',
        'tokencount: {n}',
        'tokens2: {n}',
        'n_tokens2: {n}',
        'tokens_2: {n}',
        '--max-tokens {n}',
        '| max_tokens | {n} |',
        'It used {n} tokens.',
        '<add value="{n}" key="MaxTokens" />',
        '<setting name="MaxTokens" value="{n}" />',
        '--set=max_tokens={n}',
        'client.create(max_tokens={n}, model=m)',
        'create(max_tokens={n})',
        'f(max_tokens={n}, temperature=0)',
        '{{max_tokens={n}}}',
        'a=max_tokens={n}',
        'opts,max_tokens={n}',
        'DB_PASSWORD: max_tokens={n}',
    ],
)
def test_a_number_outside_the_bounds_is_not_marked(template: str) -> None:
    text = template.format(n=N, long=number(13), a=number(2), b=number(2, 1), c=number(3))
    digits = N if '{n}' in template else number(13) if '{long}' in template else number(2)

    assert not token_counts(text), text
    assert digits_unmarked(text, digits), text


def test_a_number_under_a_name_inside_a_url_is_left_to_the_url_reading() -> None:
    text = f'https://api.example.com/v1?max_tokens={N}'

    assert marked(text) == [(text, 'url part')]


@pytest.mark.parametrize(
    'text',
    [
        f'"totalTokenCount": {number(4, 4)}}}}}',
        f'tokenLimit: {SIX}',
        f'auth_tokens: {SIX}',
        f'{{"token": "{SIX}"}}',
        f'token: {SIX}',
        f'{{"otpToken": {SIX}}}',
        f'resetToken={number(8)}',
    ],
)
def test_a_value_key_values_reports_keeps_its_finding_and_no_mark(text: str) -> None:
    value = next(part for part in (SIX, number(4, 4), number(8)) if part in text)

    assert not token_counts(text), text
    assert digits_unmarked(text, value), text
    assert key_values_reports(text, value), text


def test_the_name_of_an_xml_pair_keeps_its_setting_name_mark_beside_a_reported_value() -> None:
    text = f'<add key="TokenLimit" value="{SIX}" />'

    assert not token_counts(text)
    assert ('TokenLimit', 'setting name') in marked(text)
    assert key_values_reports(text, SIX)


def test_four_digits_under_the_name_of_an_xml_pair_that_names_a_secret_are_marked_beside_the_name() -> None:
    text = f'<add key="TokenLimit" value="{N}" />'

    assert token_counts(text) == [N]
    assert ('TokenLimit', 'setting name') in marked(text)


def test_a_short_count_after_a_word_that_names_a_secret_is_marked() -> None:
    assert token_counts(f'auth_tokens: {N}') == [N]


def test_a_placeholder_glued_behind_the_number_keeps_a_secret_named_count_unmarked() -> None:
    assert not token_counts(f'tokenLimit: {N}{PLACEHOLDER}')
    assert token_counts(f'max_tokens: {N}{PLACEHOLDER}') == [N]


@pytest.mark.parametrize(
    'text',
    [f'accessTokens: {N}', f'API_TOKENS={SIX}', f'backup_tokens: {number(8)}'],
)
def test_a_numeric_credential_under_a_plural_tokens_name_is_marked_as_the_stated_cost(text: str) -> None:
    assert len(token_counts(text)) == 1, text


def test_a_count_under_a_plain_name_stays_a_count() -> None:
    assert marked('tally: 12/57') == [('12/57', 'count')]


def test_a_token_count_inside_a_count_is_yielded_with_both_kinds() -> None:
    text = 'max_tokens: 12 of 50'

    assert ('12', TOKEN_COUNT) in marked(text)
    assert ('12 of 50', 'count') in marked(text)


def test_a_model_finding_on_a_marked_count_is_cut_and_the_text_comes_back_as_written() -> None:
    text = f'"prompt_tokens": {N},'
    model = FakeStage('model', values={N: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist()), *default_rules()]).redact_with_findings(text)

    assert redaction.text == text


NAMES = ('prompt_tokens', 'maxOutputTokens', 'TOTAL_TOKENS', 'tokenLimit', 'auth_tokens', 'promptTokenCount')
CLOSERS = ('', ')', ',', '}', ';', '}}', '],')


def token_count_line(seed: int) -> tuple[str, bool]:
    """Draw a token-count assignment: plain, after a secret name or glued into a call, of 1 to 14 digits.

    Returns:
        The line, and whether it is a plain assignment of at most 12 digits under a name that names no secret.
    """
    rng = random.Random(seed)
    name = rng.choice(NAMES)
    digits = str(rng.randint(1, 9)) + ''.join(rng.choice('0123456789') for _ in range(rng.randint(0, 13)))
    closer = rng.choice(CLOSERS)
    form = rng.choice(['json', 'colon', 'equals', 'secret', 'call'])
    if form == 'json':
        line = f'{{"{name}": {digits}{closer}'
    elif form == 'colon':
        line = f'{name}: {digits}{closer}'
    elif form == 'equals':
        line = f'{name}={digits}{closer}'
    elif form == 'secret':
        line = f'DB_PASSWORD: {name}={digits}{closer}'
    else:
        line = f'client.create({name}={digits}{closer}'
    plain = form in {'json', 'colon', 'equals'} and len(digits) <= 12 and name in NAMES[:3]
    return line, plain


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_as_a_token_count(seed: int) -> None:
    text, plain = token_count_line(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}

    if plain:
        assert token_counts(text), text
    assert marked_characters(text).isdisjoint(reported), text


LINES = 24_000
SLOWDOWN = 4
"""How many times longer the allowlist may take on many counts than on the same number of plain lines.

A reading linear in the text stays within a small factor; one that merges or walks every count for
each assignment grows with the square of the number of lines and passes it.
"""


def seconds_to_detect(text: str) -> float:
    """Return the fewest seconds of three readings of a text by the allowlist, so a pause of the machine does not count."""
    stage = Allowlist()
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def seconds_to_detect_plain_lines() -> float:
    return seconds_to_detect('name: value\n' * LINES)


@pytest.mark.parametrize('line', [f'"prompt_tokens": {N},\n', f'tokenLimit: {N}\n', 'tally: 12/57\n'])
def test_many_counts_in_assigned_values_are_read_about_as_fast_as_plain_lines(line: str) -> None:
    assert seconds_to_detect(line * LINES) < SLOWDOWN * seconds_to_detect_plain_lines()


@functools.cache
def allowlist(max_token_count_length: int) -> Allowlist:
    return Allowlist(max_token_count_length=max_token_count_length)


def counts_under(stage: Allowlist, text: str) -> list[str]:
    return [value for value, kind in marked(text, stage) if kind == TOKEN_COUNT]


def test_the_most_digits_of_a_token_count_is_twelve_by_default() -> None:
    assert Allowlist().max_token_count_length == 12


@pytest.mark.parametrize('bound', [None, 12], ids=['default', 'twelve'])
def test_twelve_digits_are_a_token_count_and_thirteen_are_not_by_default(bound: int | None) -> None:
    stage = Allowlist() if bound is None else allowlist(bound)
    twelve, thirteen = number(12, 5), number(13, 5)

    assert counts_under(stage, f'max_tokens: {twelve}') == [twelve]
    assert not counts_under(stage, f'max_tokens: {thirteen}')


@pytest.mark.parametrize(('bound', 'longest'), [(13, 13), (4, 4)])
def test_the_most_digits_of_a_token_count_can_be_set(bound: int, longest: int) -> None:
    stage = allowlist(bound)
    marked_value, unmarked_value = number(longest, 6), number(longest + 1, 6)

    assert counts_under(stage, f'max_tokens: {marked_value}') == [marked_value]
    assert not counts_under(stage, f'max_tokens: {unmarked_value}')


def test_no_digit_bound_turns_the_token_count_mark_off_and_leaves_counts_marked() -> None:
    stage = allowlist(0)
    usage = f'{{"usage": {{"prompt_tokens": {number(4, 7)}, "completion_tokens": {number(3, 7)}}}}}'

    assert not counts_under(stage, f'max_tokens: {number(1)}')
    assert not counts_under(stage, f'max_tokens: {N}')
    assert not counts_under(stage, usage)
    assert marked(f'max_tokens: {N}\ntally: 12/57', stage) == [('12/57', 'count')]


@pytest.mark.parametrize(
    'template',
    [
        'client.create(max_tokens={n}, model=m)',
        'create(max_tokens={n})',
        'f(max_tokens={n}, temperature=0)',
        '{{max_tokens={n}}}',
        'a=max_tokens={n}',
        'opts,max_tokens={n}',
    ],
)
def test_a_larger_digit_bound_leaves_a_count_glued_to_its_name_unmarked(template: str) -> None:
    text = template.format(n=N)

    assert not counts_under(allowlist(13), text), text
    assert digits_unmarked(text, N), text


def test_a_larger_digit_bound_leaves_a_value_key_values_reports_unmarked() -> None:
    value = number(4, 4)
    text = f'"totalTokenCount": {value}}}}}'

    assert not counts_under(allowlist(13), text)
    assert key_values_reports(text, value)


def test_a_negative_digit_bound_is_refused() -> None:
    with pytest.raises(ConfigurationError, match=r'^max_token_count_length must be at least 0$'):
        Allowlist(max_token_count_length=-1)
