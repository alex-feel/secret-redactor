"""Tests of the benchmark metrics in `benchmark.score`, on hand-built cases."""

import pytest

from benchmark.generate import Case
from benchmark.score import DEFAULT_CAUGHT_FRACTION
from benchmark.score import Counts
from benchmark.score import Prediction
from benchmark.score import covered_fraction
from benchmark.score import placeholders_reported
from benchmark.score import score
from benchmark.score import score_case
from secret_redactor._placeholders import PlaceholderFormat

TEXT = 'key 0123456789 end'
SECRET = (4, 14)


def positive(*secrets: tuple[int, int], text: str = TEXT, category: str = 'c', language: str = 'en') -> Case:
    return Case('p', language, category, text, [(start, end, 'password') for start, end in secrets])


def negative(text: str = TEXT, category: str = 'n', language: str = 'en') -> Case:
    return Case('n', language, category, text, [])


def predict(*spans: tuple[int, int], second_pass_changed: bool = False) -> Prediction:
    return Prediction(spans, second_pass_changed)


def outcome(counts: Counts) -> tuple[int, int, int, int]:
    return counts.caught, counts.fully_masked, counts.partial, counts.missed


@pytest.mark.parametrize(
    ('spans', 'expected'),
    [
        ((), 0.0),
        (((4, 14),), 1.0),
        (((0, 18),), 1.0),
        (((4, 12),), 0.8),
        (((4, 5),), 0.1),
        (((4, 6), (5, 8), (12, 20)), 0.6),
        (((10, 12), (4, 6), (4, 6)), 0.4),
        (((0, 4), (14, 18)), 0.0),
    ],
)
def test_covered_fraction_counts_secret_characters_inside_the_union(
    spans: tuple[tuple[int, int], ...], expected: float
) -> None:
    assert covered_fraction(SECRET, spans) == pytest.approx(expected)


@pytest.mark.parametrize(
    ('spans', 'expected'),
    [
        (((4, 14),), (1, 1, 0, 0)),
        (((4, 12),), (1, 0, 0, 0)),
        (((4, 13),), (1, 0, 0, 0)),
        (((4, 11), (13, 14)), (1, 0, 0, 0)),
        (((4, 11),), (0, 0, 1, 0)),
        (((7, 8),), (0, 0, 1, 0)),
        (((0, 4),), (0, 0, 0, 1)),
        ((), (0, 0, 0, 1)),
    ],
)
def test_a_positive_case_is_caught_fully_masked_partial_or_missed(
    spans: tuple[tuple[int, int], ...], expected: tuple[int, int, int, int]
) -> None:
    counts = score_case(positive(SECRET), predict(*spans))
    assert outcome(counts) == expected
    assert (counts.cases, counts.positives, counts.negatives, counts.flagged) == (1, 1, 0, 0)


def test_every_secret_must_reach_the_bar_for_a_case_to_be_caught() -> None:
    text = 'a 0123456789 b ' + 'x' * 100 + ' c'
    first, second = (2, 12), (15, 115)
    case = positive(first, second, text=text)
    assert outcome(score_case(case, predict(first, (15, 94)))) == (0, 0, 1, 0)
    assert outcome(score_case(case, predict(first, (15, 95)))) == (1, 0, 0, 0)
    assert outcome(score_case(case, predict(first))) == (0, 0, 1, 0)
    assert outcome(score_case(case, predict(first, (15, 114)))) == (1, 0, 0, 0)
    assert outcome(score_case(case, predict(first, second))) == (1, 1, 0, 0)


def test_the_caught_bar_is_a_setting() -> None:
    assert DEFAULT_CAUGHT_FRACTION == 0.8
    case = positive(SECRET)
    assert outcome(score_case(case, predict((4, 9)), caught_fraction=0.5)) == (1, 0, 0, 0)
    assert outcome(score_case(case, predict((4, 13)), caught_fraction=1.0)) == (0, 0, 1, 0)
    for bad in (0.0, -0.1, 1.01):
        with pytest.raises(ValueError, match='caught fraction'):
            score_case(case, predict(), caught_fraction=bad)


def test_leak_and_over_masking_count_characters() -> None:
    counts = score_case(positive(SECRET), predict((0, 2), (6, 16)))
    assert (counts.secret_characters, counts.leaked_characters) == (10, 2)
    assert (counts.other_characters, counts.over_masked_characters) == (8, 4)
    assert counts.leak_percent == pytest.approx(20.0)
    assert counts.over_masking_percent == pytest.approx(50.0)


def test_overlapping_and_repeated_secrets_count_each_character_once() -> None:
    counts = score_case(positive((4, 10), (8, 14), (8, 14)), predict((4, 9)))
    assert (counts.secret_characters, counts.leaked_characters, counts.other_characters) == (10, 5, 8)


def test_a_negative_case_is_flagged_once_whatever_the_number_of_spans() -> None:
    counts = score_case(negative(), predict((0, 1), (2, 3), (5, 9)))
    assert (counts.cases, counts.negatives, counts.flagged, counts.positives) == (1, 1, 1, 0)
    assert (counts.other_characters, counts.over_masked_characters, counts.secret_characters) == (18, 6, 0)
    assert score_case(negative(), predict()).flagged == 0


def test_percentages_of_nothing_are_zero() -> None:
    empty = Counts()
    assert empty.leak_percent == 0.0
    assert empty.over_masking_percent == 0.0
    whole_secret = score_case(positive((0, 18)), predict())
    assert whole_secret.over_masking_percent == 0.0
    assert whole_secret.leak_percent == 100.0
    one_character = score_case(positive((0, 1), text='x'), predict())
    assert (one_character.leak_percent, one_character.over_masking_percent) == (100.0, 0.0)


def test_second_pass_changes_are_counted_per_case() -> None:
    assert score_case(negative(), predict(second_pass_changed=True)).second_pass_changes == 1
    assert score_case(positive(SECRET), predict(SECRET)).second_pass_changes == 0


def test_findings_overlapping_a_placeholder_are_counted() -> None:
    text = 'was [redacted password 2] and [redacted token 1] now'
    assert placeholders_reported(text, ((4, 25),)) == 1
    assert placeholders_reported(text, ((0, 5), (24, 31), (47, 48), (48, 52))) == 3
    assert placeholders_reported(text, ((0, 4), (25, 30), (48, 52))) == 0
    counts = score_case(negative(text), predict((0, 5), (24, 31)))
    assert counts.placeholders_reported == 2


def test_placeholders_are_recognized_in_the_configured_form() -> None:
    form = PlaceholderFormat('<<{kind}#{n}>>')
    text = 'x <<token#3>> [redacted token 1]'
    assert placeholders_reported(text, ((3, 5), (20, 25)), form) == 1
    assert score_case(negative(text), predict((3, 5)), placeholder=form).placeholders_reported == 1


@pytest.mark.parametrize('span', [(-1, 2), (3, 3), (5, 4), (0, 19)])
def test_a_span_outside_the_text_is_refused(span: tuple[int, int]) -> None:
    with pytest.raises(ValueError, match='span'):
        score_case(negative(), predict(span))


def test_counts_add_field_by_field() -> None:
    first = score_case(positive(SECRET), predict(SECRET, second_pass_changed=True))
    second = score_case(negative(), predict((0, 1)))
    total = first + second
    assert total.cases == 2
    assert (total.positives, total.negatives, total.caught, total.flagged) == (1, 1, 1, 1)
    assert total.second_pass_changes == 1
    assert total.other_characters == first.other_characters + second.other_characters
    assert total == sum([first, second], Counts())


def test_scores_break_down_by_category_and_language() -> None:
    cases = [
        positive(SECRET, category='pw', language='en'),
        positive(SECRET, category='pw', language='ru'),
        negative(category='chat', language='ru'),
        negative(category='chat', language='mixed'),
    ]
    predictions = [predict(SECRET), predict(), predict((0, 3)), predict()]
    result = score(cases, predictions)
    assert set(result.groups) == {('pw', 'en'), ('pw', 'ru'), ('chat', 'ru'), ('chat', 'mixed')}
    total = result.total()
    assert (total.cases, total.caught, total.missed, total.flagged) == (4, 1, 1, 1)
    by_category = result.by_category()
    assert set(by_category) == {'pw', 'chat'}
    assert by_category['pw'].caught == 1
    assert by_category['chat'].flagged == 1
    by_language = result.by_language()
    assert set(by_language) == {'en', 'ru', 'mixed'}
    assert by_language['ru'].missed == by_language['ru'].flagged == 1
    for breakdown in (by_category, by_language):
        assert sum(breakdown.values(), Counts()) == total


def test_scoring_passes_its_settings_to_every_case() -> None:
    cases = [positive(SECRET), negative('[redacted token 1]')]
    result = score(cases, [predict((4, 9)), predict((0, 3))], caught_fraction=0.5)
    assert result.total().caught == 1
    assert result.total().placeholders_reported == 1
    form = PlaceholderFormat('<<{kind}#{n}>>')
    assert score(cases, [predict(), predict((0, 3))], placeholder=form).total().placeholders_reported == 0


def test_scoring_needs_one_prediction_per_case() -> None:
    with pytest.raises(ValueError, match='prediction'):
        score([negative()], [])
