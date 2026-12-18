"""Tests of the reading of a count, two small numbers joined or a small percentage standing as a word."""

import random

import pytest

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages._counts import counts
from secret_redactor.stages._text import TextView

NBSP = '\u00a0'
NNBSP = '\u202f'
PLACEHOLDER = '[redacted secret 1]'


def found(text: str) -> list[str]:
    return [text[start:end] for start, end in counts(TextView(text, DEFAULT_PLACEHOLDER), PrivateKeys())]


def intervals(text: str) -> list[tuple[int, int]]:
    return counts(TextView(text, DEFAULT_PLACEHOLDER), PrivateKeys())


JOINERS = ['→', '->', '=>', '/', '\u2013']


@pytest.mark.parametrize('joiner', JOINERS)
@pytest.mark.parametrize('blanks', ['', ' ', '\t', '  '])
def test_two_numbers_joined_by_a_sign_are_a_count_with_or_without_blanks(joiner: str, blanks: str) -> None:
    count = f'12{blanks}{joiner}{blanks}57'
    assert found(f'found {count} today') == [count]


@pytest.mark.parametrize('word', ['of', 'out of', 'из'])
@pytest.mark.parametrize('blank', [' ', '\t', ' \t'])
def test_two_numbers_joined_by_a_word_are_a_count(word: str, blank: str) -> None:
    count = f'37{blank}{word}{blank}90'
    assert found(f'held {count} today') == [count]


@pytest.mark.parametrize('first', ['1', '12', '123'])
@pytest.mark.parametrize('second', ['4', '45', '456'])
def test_numbers_of_one_to_three_digits_make_a_count(first: str, second: str) -> None:
    assert found(f'ratio {first}/{second} now') == [f'{first}/{second}']


@pytest.mark.parametrize('text', ['ratio 1234/57 now', 'ratio 12/5700 now', '1234 of 90', '37 of 9000', '1000%'])
def test_a_number_of_four_digits_makes_no_count(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('text', ['12 Of 40', '12 OF 40', '12  out  of 40', '12 out  of 40', '12 - 40', '12-40', '12of40'])
def test_other_joiners_make_no_count(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('percentage', ['53%', '53 %', '53\t%', '5%', '100%'])
def test_a_percentage_of_at_most_three_digits_is_a_count(percentage: str) -> None:
    assert found(f'recall {percentage} now') == [percentage]


def test_a_percentage_with_two_blanks_before_the_sign_is_none() -> None:
    assert found('recall 53  % now') == []


@pytest.mark.parametrize('text', ['\u0662\u0661 → \u0667\u0665', '\u0661\u0662/57', '12/\u0665\u0667', '\u0665\u0663%'])
def test_a_digit_of_another_script_makes_no_count(text: str) -> None:
    assert found(f'tally {text} now') == []


@pytest.mark.parametrize('opener', ['(', '[', '«', '"', "'"])
def test_a_count_may_follow_an_opening_bracket_or_quote(opener: str) -> None:
    assert found(f'see {opener}12/57 now') == ['12/57']


@pytest.mark.parametrize('before', ['“', '{', '<', '=', 'x', '-', '.', ':'])
def test_a_count_glued_to_anything_else_is_none(before: str) -> None:
    assert found(f'see {before}12/57 now') == []


@pytest.mark.parametrize('closer', [')', ']', '»', '"', "'", '.', ',', ';', ':', '!', '?'])
def test_a_count_may_end_before_a_closer_or_a_mark(closer: str) -> None:
    assert found(f'see 12/57{closer} now') == ['12/57']
    assert found(f'see 12/57{closer}') == ['12/57']


def test_a_count_may_end_before_several_closers_and_marks_and_before_a_line_break() -> None:
    assert found('see (12/57)."; now') == ['12/57']
    assert found('see 12/57\nnext line') == ['12/57']
    assert found(f'see 12/57{NBSP}now') == ['12/57']


@pytest.mark.parametrize(
    'text',
    ['12/57x', '12/57-', '1/2/3', 'ratio 1/2/3 now', '1,475 of 2,000', '{"tally": "12/57"}', '{12/57}', '<12/57>', 'x=12/57'],
)
def test_a_count_that_does_not_stand_as_a_word_is_none(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [
        'recall 12 → 57 → 90 now',
        'The door code changed 482 / 913 / 220 last week.',
        'password retries 3 -> 5 -> 8',
        'workers: 2 → 4 → 8 → 16',
        'went 30 of 60 of 90',
        'ratio 12 → 57/90 now',
        'ratio 12/57 → 90 now',
        'ratio 12 \u2013 57 \u2013 90 now',
    ],
)
def test_two_numbers_in_a_chain_of_three_or_more_are_none(text: str) -> None:
    assert found(text) == []


def test_two_counts_joined_by_a_joiner_are_none() -> None:
    assert found('share 3/40 → 5/40 now') == []


@pytest.mark.parametrize(
    ('text', 'count'),
    [
        ('a score of 12/40 now', '12/40'),
        ('went from start → 12/40 now', '12/40'),
        ('ratio 12/40 → done', '12/40'),
        ('ratio 12/40 of them', '12/40'),
    ],
)
def test_a_joiner_with_no_digit_beyond_it_makes_no_chain(text: str, count: str) -> None:
    assert found(text) == [count]


def test_a_chain_ends_at_its_line() -> None:
    assert found('went 7 →\n12 → 57 now') == ['12 → 57']


@pytest.mark.parametrize(('text', 'percentage'), [('went 30 → 60 → 90% now', '90%'), ('coverage 75 → 90% now', '90%')])
def test_a_percentage_after_a_number_and_a_joiner_is_still_a_count(text: str, percentage: str) -> None:
    assert found(text) == [percentage]


def test_a_count_inside_a_json_value_followed_by_more_fields_is_a_count() -> None:
    assert found('{"tally": "12/57", "runs": 3}') == ['12/57']


def test_a_count_right_before_a_placeholder_is_a_count() -> None:
    assert found(f'see 12/57{PLACEHOLDER} now') == ['12/57']


@pytest.mark.parametrize('text', ['see 12/57[x] now', f'see 12/57){PLACEHOLDER} now', 'see 53%[note] now'])
def test_a_count_before_a_bracket_that_starts_no_placeholder_or_after_a_closer_is_none(text: str) -> None:
    assert found(text) == []


def test_a_count_and_a_percentage_may_share_a_number() -> None:
    assert found('12 of 50 % done') == ['12 of 50', '50 %']
    assert found('12 → 50 % done') == ['12 → 50', '50 %']
    assert intervals('12 of 50 % done') == [(0, 8), (6, 10)]


def test_a_percentage_glued_to_a_count_leaves_only_the_percentage() -> None:
    assert found('12 of 50% done') == ['50%']


def test_a_slash_opens_no_percentage() -> None:
    assert found('12/50 % done') == ['12/50']


@pytest.mark.parametrize('space', [' ', '\t', NBSP, NNBSP])
@pytest.mark.parametrize('openers', ['', '(', '"', '«', '[', '("', '{(', '\u201c(', '\u2018"', '\u201e«', '<['])
def test_a_digit_group_right_before_a_count_leaves_it_none(space: str, openers: str) -> None:
    assert found(f'door code 831{space}{openers}851 \u2013 5 tries') == []


def test_a_hyphen_after_a_digit_and_an_opening_bracket_before_a_count_leave_it_none() -> None:
    assert found('code 831-(851 \u2013 5)') == []


def test_digit_groups_written_with_no_break_spaces_hold_no_count() -> None:
    assert found(f'found: 56{NBSP}196 из 42{NBSP}478') == []


def test_a_digit_of_another_script_before_the_blank_leaves_the_count_none() -> None:
    assert found('code \u0663 12/57 tries') == []


def test_a_word_ending_in_a_digit_before_a_count_leaves_it_none() -> None:
    assert found('A1 12 → 57') == []


@pytest.mark.parametrize('text', ['7  12 → 57', '7\n12 → 57', '7: 12 → 57'])
def test_a_digit_two_blanks_away_on_the_line_before_or_before_a_mark_leaves_the_count(text: str) -> None:
    assert found(text) == ['12 → 57']


@pytest.mark.parametrize('space', [' ', NBSP, NNBSP])
def test_a_digit_group_right_after_a_count_leaves_it_none(space: str) -> None:
    assert found(f'5 of 12{space}500 runs') == []


@pytest.mark.parametrize(
    'text',
    [
        '12/05 2026',
        'door code 12/05 731',
        'door code 12/05, 731',
        '(12/05) 731',
        'at 12/05 10:30',
        '12/57 \u0663',
        '12/40 13/40',
        'done 12/57. 3 more',
    ],
)
def test_a_count_followed_by_closers_marks_a_space_and_a_digit_is_none(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(('text', 'last'), [('12/40, 13/40', '13/40'), ('53%, 61%', '61%')])
def test_of_counts_separated_by_commas_only_the_last_is_a_count(text: str, last: str) -> None:
    assert found(text) == [last]


def test_a_percentage_followed_by_a_digit_is_none_while_the_count_before_it_stays() -> None:
    assert found('12 of 50 % 7') == ['12 of 50']


@pytest.mark.parametrize('text', ['5 of 12\t500 runs', '5 of 12  500 runs', '12/57.\n500', '12/57 (500)'])
def test_a_tab_two_blanks_a_line_break_or_an_opener_before_a_following_digit_leave_the_count(text: str) -> None:
    assert len(found(text)) == 1
    assert found(text)[0] in {'5 of 12', '12/57'}


def key_block(last_line: str) -> str:
    """Build a private key block at run time whose last body line is the one given.

    Returns:
        The block, armor lines included.
    """
    dashes = '-' * 5
    label = 'PRIVATE' + ' KEY'
    rng = random.Random(20261218)
    body = [synth.random_string(rng, synth.BASE64, 64) for _ in range(3)]
    return '\n'.join([f'{dashes}BEGIN {label}{dashes}', *body, last_line, f'{dashes}END {label}{dashes}'])


def test_a_count_inside_a_private_key_block_is_none_and_one_after_it_is_a_count() -> None:
    block = key_block('12/3')
    assert PrivateKeys().detect(block)
    assert found(block) == []
    assert found(f'{block}\nratio 12/3 done') == ['12/3']


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('(12/57).', [(1, 6)]),
        ('see 12 → 57!', [(4, 11)]),
        ('"53 %",', [(1, 5)]),
        ('a 37 out of 90?)', [(2, 14)]),
    ],
)
def test_the_interval_runs_from_the_first_digit_through_the_last_digit_or_the_percent_sign(
    text: str, expected: list[tuple[int, int]]
) -> None:
    assert intervals(text) == expected
