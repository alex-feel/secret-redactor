"""The benchmark's metrics, and the scoring of predicted spans against labelled cases.

A prediction is the list of spans a configuration reports for a case's text, as start and end
offsets, plus whether redacting the redacted text changed it. The metrics are defined as follows.

- The *covered fraction* of a secret is the number of its characters inside the union of the predicted
  spans, divided by its length.
- A case with at least one secret is a *positive* case. It is *caught* when every secret's covered
  fraction is at least the caught fraction (a setting, 0.8 by default, kept so the figures compare
  with common practice), *fully masked* when every secret's covered fraction is 1, *partial* when it
  is not caught but some secret is covered above 0, and *missed* otherwise. A fully masked case is also
  caught.
- A case with no secret is a *negative* case. It is *flagged* when any predicted span exists, counted
  once per case however many spans there are.
- *Leak %* is the number of secret characters outside every predicted span, over all secret
  characters. *Over-masking %* is the number of other characters inside a predicted span, over all
  other characters. Both are summed over cases before dividing, and both are 0 when their denominator
  is 0.
- *Second-pass changes* counts the cases where redacting the redacted text changed it.
- *Placeholders reported* counts the predicted spans that share a character with a placeholder already
  present in the case's text, recognized in the configured placeholder form. It must be 0.

Every metric is kept per category and language, and can be summed by category, by language or over
all cases.
"""

from collections import defaultdict
from collections.abc import Iterable
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import fields
from typing import Self

from benchmark.generate import Case
from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import union
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat

DEFAULT_CAUGHT_FRACTION = 0.8
"""The covered fraction every secret of a case must reach for the case to count as caught."""


@dataclass(frozen=True, slots=True)
class Prediction:
    """What a configuration reported for one case.

    Attributes:
        spans: The predicted spans, as start and end offsets into the case's text, in any order,
            overlapping or not.
        second_pass_changed: Whether redacting the redacted text changed it.
    """

    spans: tuple[Interval, ...]
    second_pass_changed: bool = False


@dataclass(frozen=True, slots=True)
class Counts:
    """The raw counts behind the metrics, for one case or summed over many.

    Attributes:
        cases: The number of cases.
        positives: The number of cases holding a secret.
        caught: The positive cases whose every secret is covered to the caught fraction.
        fully_masked: The positive cases whose every secret is covered in full.
        partial: The positive cases not caught with some secret covered above 0.
        missed: The positive cases with no secret character covered.
        negatives: The number of cases holding no secret.
        flagged: The negative cases with at least one predicted span.
        secret_characters: The characters inside a secret.
        leaked_characters: The secret characters outside every predicted span.
        other_characters: The characters outside every secret.
        over_masked_characters: The other characters inside a predicted span.
        second_pass_changes: The cases whose redacted text a second redaction changed.
        placeholders_reported: The predicted spans sharing a character with an existing placeholder.
    """

    cases: int = 0
    positives: int = 0
    caught: int = 0
    fully_masked: int = 0
    partial: int = 0
    missed: int = 0
    negatives: int = 0
    flagged: int = 0
    secret_characters: int = 0
    leaked_characters: int = 0
    other_characters: int = 0
    over_masked_characters: int = 0
    second_pass_changes: int = 0
    placeholders_reported: int = 0

    def __add__(self, other: Self) -> Self:
        """Sum two counts field by field.

        Args:
            other: The counts to add.

        Returns:
            The summed counts.
        """
        return type(self)(*(getattr(self, field.name) + getattr(other, field.name) for field in fields(self)))

    @property
    def leak_percent(self) -> float:
        """The secret characters left uncovered, as a percentage of all secret characters."""
        return _percent(self.leaked_characters, self.secret_characters)

    @property
    def over_masking_percent(self) -> float:
        """The other characters covered, as a percentage of all characters outside secrets."""
        return _percent(self.over_masked_characters, self.other_characters)


@dataclass(frozen=True, slots=True)
class Score:
    """The counts of a scored set of cases, per category and language.

    Attributes:
        groups: The summed counts of each pair of category and language present in the cases.
    """

    groups: dict[tuple[str, str], Counts]

    def total(self) -> Counts:
        """Sum the counts over all cases.

        Returns:
            The counts of every case.
        """
        return sum(self.groups.values(), Counts())

    def by_category(self) -> dict[str, Counts]:
        """Sum the counts per category, over all languages.

        Returns:
            The counts of each category present.
        """
        return self._by(0)

    def by_language(self) -> dict[str, Counts]:
        """Sum the counts per language, over all categories.

        Returns:
            The counts of each language present.
        """
        return self._by(1)

    def _by(self, position: int) -> dict[str, Counts]:
        sums: defaultdict[str, Counts] = defaultdict(Counts)
        for key, counts in self.groups.items():
            sums[key[position]] += counts
        return dict(sums)


def _percent(part: int, whole: int) -> float:
    return 100.0 * part / whole if whole else 0.0


def _size(intervals: Iterable[Interval]) -> int:
    return sum(end - start for start, end in intervals)


def covered_fraction(secret: Interval, spans: Iterable[Interval]) -> float:
    """Measure how much of a secret the predicted spans cover.

    Args:
        secret: The secret's start and end offsets.
        spans: The predicted spans, in any order, overlapping or not.

    Returns:
        The share of the secret's characters inside the union of the spans, from 0 to 1.
    """
    covered = _size(intersect(secret, union(spans)))
    return covered / (secret[1] - secret[0])


def placeholders_reported(text: str, spans: Iterable[Interval], placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> int:
    """Count the predicted spans that touch a placeholder already present in a text.

    Args:
        text: The text the spans point into.
        spans: The predicted spans.
        placeholder: The placeholder form to recognize.

    Returns:
        The number of spans sharing at least one character with a placeholder of that form.
    """
    regions = [(start, end) for start, end, _, _ in placeholder.finditer(text)]
    return sum(1 for span in spans if intersect(span, regions))


def _check(case: Case, spans: Iterable[Interval]) -> None:
    for start, end in spans:
        if not 0 <= start < end <= len(case.text):
            raise ValueError(f'a predicted span of case {case.id} lies outside its text: {start}..{end}')


def score_case(
    case: Case,
    prediction: Prediction,
    *,
    caught_fraction: float = DEFAULT_CAUGHT_FRACTION,
    placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
) -> Counts:
    """Score one case.

    Args:
        case: The labelled case.
        prediction: What a configuration reported for it.
        caught_fraction: The covered fraction every secret must reach for the case to count as caught.
        placeholder: The placeholder form that existing placeholders in the text are written in.

    Returns:
        The counts of the case.

    Raises:
        ValueError: When `caught_fraction` is not above 0 and at most 1, or a predicted span is empty or
            lies outside the text.
    """
    if not 0 < caught_fraction <= 1:
        raise ValueError(f'the caught fraction must be above 0 and at most 1, not {caught_fraction}')
    _check(case, prediction.spans)
    predicted = union(prediction.spans)
    secrets = union((start, end) for start, end, _ in case.secrets)
    secret_characters = _size(secrets)
    covered_secret = sum(_size(intersect(secret, predicted)) for secret in secrets)
    other_characters = len(case.text) - secret_characters
    counts = Counts(
        cases=1,
        secret_characters=secret_characters,
        leaked_characters=secret_characters - covered_secret,
        other_characters=other_characters,
        over_masked_characters=_size(predicted) - covered_secret,
        second_pass_changes=int(prediction.second_pass_changed),
        placeholders_reported=placeholders_reported(case.text, prediction.spans, placeholder),
    )
    if not case.secrets:
        return counts + Counts(negatives=1, flagged=int(bool(predicted)))
    fractions = [covered_fraction((start, end), predicted) for start, end, _ in case.secrets]
    caught = all(fraction >= caught_fraction for fraction in fractions)
    return counts + Counts(
        positives=1,
        caught=int(caught),
        fully_masked=int(all(fraction == 1 for fraction in fractions)),
        partial=int(not caught and any(fraction > 0 for fraction in fractions)),
        missed=int(not any(fraction > 0 for fraction in fractions)),
    )


def score(
    cases: Sequence[Case],
    predictions: Sequence[Prediction],
    *,
    caught_fraction: float = DEFAULT_CAUGHT_FRACTION,
    placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
) -> Score:
    """Score a set of cases.

    Args:
        cases: The labelled cases.
        predictions: One prediction per case, in the same order.
        caught_fraction: The covered fraction every secret must reach for a case to count as caught.
        placeholder: The placeholder form that existing placeholders in the texts are written in.

    Returns:
        The counts per category and language.

    Raises:
        ValueError: When the number of predictions differs from the number of cases, or as
            `score_case` raises.
    """
    if len(cases) != len(predictions):
        raise ValueError(f'scoring needs one prediction per case: {len(cases)} cases, {len(predictions)} predictions')
    groups: defaultdict[tuple[str, str], Counts] = defaultdict(Counts)
    for case, prediction in zip(cases, predictions, strict=True):
        groups[case.category, case.language] += score_case(
            case, prediction, caught_fraction=caught_fraction, placeholder=placeholder
        )
    return Score(dict(groups))
