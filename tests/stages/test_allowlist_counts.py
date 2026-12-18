"""Tests of the allowlist marking a count of small numbers, in prose and inside an assigned value."""

import random

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import default_rules
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

COUNT = 'count'
PLACEHOLDER = '[redacted secret 1]'
RULES = default_rules()


def counted(text: str) -> list[str]:
    return [value for value, kind in marked(text) if kind == COUNT]


def reported(stage: Entropy | Keywords | KeyValues, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


def rule_characters(text: str) -> set[int]:
    return {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}


@pytest.mark.parametrize(
    ('text', 'count'),
    [('Scanner tally: 12 → 57 found', '12 → 57'), ('Logins held 37 of 90 before', '37 of 90'), ('Recall 53% now', '53%')],
)
def test_a_count_in_prose_is_marked_whole(text: str, count: str) -> None:
    assert (count, COUNT) in marked(text)


@pytest.mark.parametrize('text', ['recall 12 → 57 → 90 now', 'The door code changed 482 / 913 / 220 last week.'])
def test_a_chain_of_three_numbers_is_not_marked(text: str) -> None:
    assert counted(text) == []


def test_a_count_and_a_percentage_that_share_a_number_are_two_spans() -> None:
    assert counted('12 of 50 % done') == ['12 of 50', '50 %']


def test_a_count_that_is_a_link_target_keeps_both_spans() -> None:
    assert ('12/40', COUNT) in marked('see [notes](12/40) now')
    assert ('12/40', 'link target') in marked('see [notes](12/40) now')


@pytest.mark.parametrize(
    ('text', 'count'),
    [
        ('tally: 12 → 57', '12 → 57'),
        ('Note: ratio 3/40', '3/40'),
        ('{"tally": "12/57", "runs": 3}', '12/57'),
        ('Note: [notes](docs/a.md)(12/40) now', '12/40'),
        (f'tally: 52/714{PLACEHOLDER}', '52/714'),
    ],
)
def test_a_count_under_a_plain_name_is_marked(text: str, count: str) -> None:
    assert counted(text) == [count]


@pytest.mark.parametrize(
    ('text', 'count'),
    [
        ('password: 37 of 90', '37 of 90'),
        ('api_key: 12 of 40', '12 of 40'),
        ('{"password": "3/40", "user": "app"}', '3/40'),
        ('DB_PASSWORD: 52/71', '52/71'),
        (f'{PLACEHOLDER} DB_PASSWORD: 52/71', '52/71'),
    ],
)
def test_a_count_under_a_name_that_names_a_secret_is_marked_but_for_what_key_values_reports(text: str, count: str) -> None:
    assert counted(text) == [count]


def test_a_count_key_values_reports_under_a_secret_name_stays_unmarked() -> None:
    text = 'DB_PASSWORD: 52/714'
    assert reported(KeyValues(), text) == ['52/714']
    assert counted(text) == []
    assert not marked_characters(text) & set(range(13, 19))


@pytest.mark.parametrize('text', [f'DB_PASSWORD: 52/714{PLACEHOLDER}', f'{PLACEHOLDER}DB_PASSWORD: 52/714'])
def test_a_count_under_a_secret_name_stays_unmarked_where_a_placeholder_keeps_key_values_from_reading(text: str) -> None:
    assert reported(KeyValues(), text) == []
    assert counted(text) == []
    start = text.index('52/714')
    assert not marked_characters(text) & set(range(start, start + 6))


def test_a_count_glued_to_its_name_with_an_equals_sign_stays_unmarked() -> None:
    assert counted('password=12/40') == []
    assert not marked_characters('password=12/40')


def test_a_count_a_naming_word_reads_stays_unmarked() -> None:
    text = 'password 123->456'
    assert '123->456' in reported(Keywords(), text)
    assert counted(text) == []


def high_entropy_run() -> str:
    """Return the first seeded run of 32 letters and digits that `Entropy` reports with a count glued behind it.

    Returns:
        The run.

    Raises:
        AssertionError: When no seed gives such a run.
    """
    for seed in range(400):
        run = synth.random_string(random.Random(seed), synth.ALNUM, 32)
        text = f'see {run}(12/57) now'
        if any('(12/57)' in value for value in reported(Entropy(), text)):
            return run
    raise AssertionError('no seeded run is reported with the count')


def test_a_count_inside_a_value_entropy_reports_stays_unmarked_and_marks_alone() -> None:
    run = high_entropy_run()
    assert counted(f'see {run}(12/57) now') == []
    assert counted('see (12/57) now') == ['12/57']


@pytest.mark.parametrize('text', ['found 47 left', 'tally: 47', 'password: 47', 'Note: 812'])
def test_a_lone_number_is_never_marked(text: str) -> None:
    assert counted(text) == []
    assert not marked_characters(text)


LEADS = ('', 'Results ', 'Scanner run, ', 'Recall on keys ')
NAMES = ('tally', 'Note', 'password', 'api_key', 'DB_PASSWORD')
FORMS = ('{n}: ', '{n} = ', '"{n}": "', '{n}=')
JOINERS = ('→', '->', '=>', '/', '\u2013', ' of ', ' out of ', ' из ', '\tof\t')
OPENERS = ('', '', '(', '[', '«', '"', "'")
CLOSERS = ')]»"\'.,;:!?'


def number(rng: random.Random) -> str:
    return ''.join(rng.choice('0123456789') for _ in range(rng.randint(1, 3)))


def drawn_count(rng: random.Random) -> str:
    if rng.random() < 0.25:
        return number(rng) + rng.choice(['%', ' %', '\t%'])
    joiner = rng.choice(JOINERS)
    if joiner.strip() in {'→', '->', '=>', '/', '\u2013'}:
        blanks = rng.choice(['', ' ', '\t', '  '])
        joiner = f'{blanks}{joiner}{blanks}'
    return number(rng) + joiner + number(rng)


def count_line(seed: int) -> tuple[str, tuple[int, int] | None]:
    """Draw a line that holds a count, with the interval it must be marked over when it stands as a word.

    Returns:
        The line, and the count's interval when nothing beside it keeps it from being marked whole,
        else `None`.
    """
    rng = random.Random(seed)
    text = rng.choice(LEADS)
    whole = True
    if rng.random() < 0.6:
        form = rng.choice(FORMS)
        text += form.format(n=rng.choice(NAMES))
        whole = form != '{n}='
        quoted = form.startswith('"')
    else:
        quoted = False
    if rng.random() < 0.2:
        text += rng.choice(['831 ', '7 ', '12 '])
        whole = False
    if not quoted and not text.endswith('=') and text and not text.endswith(' '):
        text += ' '
    text += rng.choice(OPENERS)
    count = drawn_count(rng)
    start = len(text)
    text += count
    end = len(text)
    text += ('"' if quoted else '') + ''.join(rng.choice(CLOSERS) for _ in range(rng.randint(0, 2)))
    tail = rng.random()
    if tail < 0.2:
        text += rng.choice([' 500 runs', ' 2026'])
        whole = False
    elif tail < 0.4:
        text += ' ' + synth.random_string(rng, synth.ALNUM, rng.randint(6, 40))
        whole = False
    elif tail < 0.7:
        text += ' left over'
    return text, (start, end) if whole else None


@settings(max_examples=300, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_a_marked_count_and_a_count_standing_as_a_word_is_marked_whole(seed: int) -> None:
    text, whole = count_line(seed)
    reported_by_rules = rule_characters(text)
    marked_by_allowlist = marked_characters(text)

    assert marked_by_allowlist.isdisjoint(reported_by_rules), text
    if whole is not None and reported_by_rules.isdisjoint(range(*whole)):
        assert (text[whole[0] : whole[1]], COUNT) in marked(text), text
