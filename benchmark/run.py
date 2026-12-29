"""The benchmark's measuring core: run a configuration over cases, score it and keep the counts.

`measure` runs a redactor over labeled cases: for each case it redacts the text once, takes the
findings as the predicted spans, and redacts the redacted text again to see whether a second pass
changes it. Besides the metrics of `benchmark.score` it counts, for the negative cases, how many each
stage flagged, and it keeps each case's prediction and the names of the stages behind it.

`document` lays the counts of measured configurations out as a results document, the form
`results.json` next to this module holds; `merge` stores newly measured configurations in a stored
document, keeping the others, and `differences` lists every count in which two documents differ.
`render` makes the results table, `results.md`, from a document, and `render_measured` the tables a run
prints, under a heading that names the run as their source. `load_cases` reads labeled cases from a
JSON Lines file. The command line that runs all of this is `benchmark.cli`.
"""

import json
import platform
import sys
import time
from collections import Counter
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import asdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from benchmark import configs
from benchmark.configs import UsageError
from benchmark.generate import CATEGORIES
from benchmark.generate import LANGUAGES
from benchmark.generate import Case
from benchmark.score import DEFAULT_CAUGHT_FRACTION
from benchmark.score import Counts
from benchmark.score import Prediction
from benchmark.score import Score
from benchmark.score import score
from secret_redactor import Redactor

RESULTS_DIR = Path(__file__).resolve().parent
"""The directory holding `results.json` and `results.md`."""

CATEGORY_ORDER = CATEGORIES
"""The order of the categories in the results; categories of an external file follow, sorted."""

SETTINGS = ('seed', 'size', 'caught_fraction', 'platform', 'python')
"""The fields of a results document that two documents must share to be merged."""

type Document = dict[str, Any]
"""A results document, as `results.json` holds it."""


class CasesError(ValueError):
    """A labeled cases file cannot be read; the message names the line and never quotes its text."""


@dataclass(frozen=True, slots=True)
class Measurement:
    """What one configuration did on a set of cases.

    Attributes:
        score: The counts per category and language.
        flagged_by_stage: For each category and language with a flagged negative case, how many of its
            negative cases each stage flagged.
        seconds: The time the two redactions of every case took.
        predictions: The prediction of each case, in case order.
        stages: The names of the library's stages behind each case's findings, in case order.
    """

    score: Score
    flagged_by_stage: dict[tuple[str, str], dict[str, int]]
    seconds: float
    predictions: tuple[Prediction, ...]
    stages: tuple[frozenset[str], ...]


def predict(redactor: Redactor, text: str) -> tuple[Prediction, frozenset[str]]:
    """Run a redactor on a text and once more on its output.

    Args:
        redactor: The configuration's redactor.
        text: The case's text.

    Returns:
        The prediction, and the names of the stages behind its findings.
    """
    redaction = redactor.redact_with_findings(text)
    spans = tuple((finding.start, finding.end) for finding in redaction.findings)
    changed = redactor.redact(redaction.text) != redaction.text
    stages = frozenset(stage for finding in redaction.findings for stage in finding.stages)
    return Prediction(spans, second_pass_changed=changed), stages


def measure(redactor: Redactor, cases: Sequence[Case]) -> Measurement:
    """Run a redactor over cases and score it.

    Args:
        redactor: The configuration's redactor.
        cases: The labeled cases.

    Returns:
        The measurement.
    """
    started = time.perf_counter()
    predictions: list[Prediction] = []
    behind: list[frozenset[str]] = []
    flagged: dict[tuple[str, str], Counter[str]] = {}
    for case in cases:
        prediction, stages = predict(redactor, case.text)
        predictions.append(prediction)
        behind.append(stages)
        if not case.secrets and stages:
            flagged.setdefault((case.category, case.language), Counter()).update(stages)
    seconds = time.perf_counter() - started
    by_stage = {group: dict(sorted(counter.items())) for group, counter in flagged.items()}
    return Measurement(score(cases, predictions), by_stage, seconds, tuple(predictions), tuple(behind))


def _group_order(group: tuple[str, str]) -> tuple[int, str, int, str]:
    category, language = group
    known = len(CATEGORY_ORDER)
    category_rank = CATEGORY_ORDER.index(category) if category in CATEGORY_ORDER else known
    language_rank = LANGUAGES.index(language) if language in LANGUAGES else len(LANGUAGES)
    return category_rank, category, language_rank, language


def groups(measurement: Measurement) -> list[dict[str, Any]]:
    """Lay out a measurement's counts as the groups a results document stores.

    Args:
        measurement: The measurement.

    Returns:
        One entry per category and language, in category and language order: every count of the
        group and how many of its negative cases each stage flagged.
    """
    entries: list[dict[str, Any]] = []
    for group in sorted(measurement.score.groups, key=_group_order):
        category, language = group
        counts = asdict(measurement.score.groups[group])
        stages = measurement.flagged_by_stage.get(group, {})
        entries.append({'category': category, 'language': language, **counts, 'flagged_by_stage': stages})
    return entries


def document(measurements: Mapping[str, Measurement], *, seed: int | None, size: int) -> Document:
    """Build the results document of measured configurations.

    Args:
        measurements: The measurement of each configuration, in the order to keep.
        seed: The seed the cases were generated from, or None for cases read from a file.
        size: The number of cases.

    Returns:
        The document: the settings, then each configuration's groups in category and language order.
    """
    return {
        'seed': seed,
        'size': size,
        'caught_fraction': DEFAULT_CAUGHT_FRACTION,
        'platform': f'{platform.system()} {platform.machine()}',
        'python': f'{platform.python_implementation()} {sys.version_info.major}.{sys.version_info.minor}',
        'configurations': {name: groups(measurement) for name, measurement in measurements.items()},
    }


def dump(results: Document) -> str:
    """Serialize a results document the way `results.json` stores it.

    Args:
        results: The document.

    Returns:
        The JSON text, indented, with a final line break.
    """
    return json.dumps(results, indent=2, ensure_ascii=False) + '\n'


def merge(existing: Document | None, new: Document) -> Document:
    """Store newly measured configurations in a results document, keeping the others.

    Args:
        existing: The stored document, or None when there is none.
        new: The document of the configurations just measured.

    Returns:
        A document with every configuration of both, in the order of the results table; when there
        is no stored document, the new one as it is, with its configurations in the order they were
        measured.

    Raises:
        UsageError: When the two documents differ in a setting, so their counts cannot share a table.
    """
    if existing is None:
        return new
    for field in SETTINGS:
        if existing[field] != new[field]:
            raise UsageError(
                f'results.json holds {field} {existing[field]!r} and this run {new[field]!r}; '
                'run every configuration with the same settings'
            )
    merged = {**existing['configurations'], **new['configurations']}
    order = sorted(merged, key=configs.CHECKED.index)
    return {**new, 'configurations': {name: merged[name] for name in order}}


def differences(expected: Document, actual: Document, names: Iterable[str]) -> list[str]:
    """List every count in which a measurement differs from a results document.

    Args:
        expected: The stored document.
        actual: The measured document.
        names: The configurations to compare.

    Returns:
        One line per differing count, missing group or missing configuration; empty when all match.
    """
    lines: list[str] = []
    for name in names:
        if name not in expected['configurations']:
            lines.append(f'{name}: not in results.json')
            continue
        stored = {(g['category'], g['language']): g for g in expected['configurations'][name]}
        measured = {(g['category'], g['language']): g for g in actual['configurations'].get(name, [])}
        for group in sorted(stored.keys() | measured.keys(), key=_group_order):
            where = f'{name} {group[0]}/{group[1]}'
            if group not in measured:
                lines.append(f'{where}: in results.json, not measured')
            elif group not in stored:
                lines.append(f'{where}: measured, not in results.json')
            else:
                lines.extend(
                    f'{where} {field}: results.json {stored[group][field]}, measured {measured[group][field]}'
                    for field in stored[group]
                    if stored[group][field] != measured[group][field]
                )
    return lines


def without_second_pass(groups: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Drop the second-pass count from groups whose second pass is undefined, such as those of a union of spans.

    The tables of a document whose groups hold no second-pass count show no second-pass column.

    Args:
        groups: The groups, as `groups` lays them out.

    Returns:
        The groups without `second_pass_changes`.
    """
    return [{field: value for field, value in group.items() if field != 'second_pass_changes'} for group in groups]


def _counts(group: Mapping[str, Any]) -> Counts:
    return Counts(**{field: group[field] for field in Counts.__dataclass_fields__ if field in group})


def _sums(groups: Iterable[Mapping[str, Any]], position: str) -> dict[str, tuple[Counts, Counter[str]]]:
    sums: dict[str, tuple[Counts, Counter[str]]] = {}
    for group in groups:
        counts, stages = sums.get(group[position], (Counts(), Counter[str]()))
        sums[group[position]] = (counts + _counts(group), stages + Counter(group['flagged_by_stage']))
    return sums


_COLUMNS = (
    'Cases',
    'Caught',
    'Fully masked',
    'Partial',
    'Missed',
    'Flagged',
    'Leak %',
    'Over-masking %',
    'Second-pass changes',
    'Placeholders reported',
)


def _columns(second_pass: bool) -> tuple[str, ...]:
    return _COLUMNS if second_pass else tuple(column for column in _COLUMNS if column != 'Second-pass changes')


def _cells(counts: Counts, second_pass: bool) -> list[str]:
    numbers = [counts.cases, counts.caught, counts.fully_masked, counts.partial, counts.missed, counts.flagged]
    return [
        *map(str, numbers),
        f'{counts.leak_percent:.2f}',
        f'{counts.over_masking_percent:.2f}',
        *([str(counts.second_pass_changes)] if second_pass else []),
        str(counts.placeholders_reported),
    ]


def _table(header: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    lines = [f'| {" | ".join(header)} |', f'|{" --- |" * len(header)}']
    lines.extend(f'| {" | ".join(row)} |' for row in rows)
    return lines


def _stages(stages: Counter[str]) -> str:
    return ', '.join(f'{stage} {count}' for stage, count in sorted(stages.items())) or 'none'


def _second_pass(groups: Iterable[Mapping[str, Any]]) -> bool:
    return all('second_pass_changes' in group for group in groups)


def _configuration(name: str, groups: list[dict[str, Any]]) -> list[str]:
    known = configs.CONFIGURATIONS.get(name)
    lines = [f'## {name}', '']
    if known is not None:
        lines.extend([f'Runs {known.description}.', ''])
    by_category = _sums(groups, 'category')
    second_pass, columns = _second_pass(groups), _columns(_second_pass(groups))
    lines.extend([f'### {name} by category', ''])
    by_category_rows = ([category, *_cells(c, second_pass)] for category, (c, _) in by_category.items())
    lines.extend(_table(('Category', *columns), by_category_rows))
    lines.extend(['', f'### {name} by language', ''])
    by_language = sorted(_sums(groups, 'language').items(), key=_language)
    rows = ([language, *_cells(c, second_pass)] for language, (c, _) in by_language)
    lines.extend(_table(('Language', *columns), rows))
    lines.extend(['', f'### {name}: flagged negative cases by stage', ''])
    negatives = [(category, c, stages) for category, (c, stages) in by_category.items() if c.negatives]
    rows = ([category, str(c.negatives), str(c.flagged), _stages(stages)] for category, c, stages in negatives)
    lines.extend(_table(('Category', 'Negatives', 'Flagged', 'Flagged by stage'), rows))
    return [*lines, '']


def _language(item: tuple[str, object]) -> tuple[int, str]:
    language = item[0]
    return (LANGUAGES.index(language) if language in LANGUAGES else len(LANGUAGES), language)


def case_count(count: int) -> str:
    """Name a number of cases in words.

    Args:
        count: The number.

    Returns:
        `1 case`, or the number and `cases`.
    """
    return f'{count} case' if count == 1 else f'{count} cases'


def _page(title: str, source: str, results: Document) -> str:
    if results['seed'] is None:
        cases = f'- Cases: {case_count(results["size"])} from a labeled file'
    else:
        cases = f'- Generated cases: seed {results["seed"]}, {case_count(results["size"])}'
    lines = [
        f'# {title}',
        '',
        source,
        '',
        f'- Platform: {results["platform"]}, {results["python"]}',
        cases,
        f'- Caught fraction: {results["caught_fraction"]}',
        '',
        '## Totals',
        '',
    ]
    configurations = results['configurations']
    totals = {name: sum(map(_counts, groups), Counts()) for name, groups in configurations.items()}
    second_pass = _second_pass(group for groups in configurations.values() for group in groups)
    rows = ([name, *_cells(c, second_pass)] for name, c in totals.items())
    lines.extend(_table(('Configuration', *_columns(second_pass)), rows))
    lines.append('')
    for name, groups in results['configurations'].items():
        lines.extend(_configuration(name, groups))
    return '\n'.join(lines[:-1]) + '\n'


def render(results: Document) -> str:
    """Render the stored results table, `results.md`, from a results document as Markdown.

    Args:
        results: The document, as `results.json` holds it.

    Returns:
        The page: where it comes from, the settings, the totals of every configuration, then each
        configuration by category, by language and by the stages that flagged negative cases.
    """
    source = (
        'This page is rendered from `results.json` by `python -m benchmark run --write`. '
        'The metrics are defined in [the benchmark documentation](../docs/benchmark.md).'
    )
    return _page('Benchmark results', source, results)


MEASURED_SOURCE = (
    'The counts below were measured by this run; only `--write` stores them in `results.json`. '
    'The metrics are defined in `docs/benchmark.md`.'
)
"""The source line of a run's printed tables, naming the command that stores them."""


def render_measured(results: Document, source: str = MEASURED_SOURCE) -> str:
    """Render the tables of a run's own measurements as Markdown, as the command prints them.

    Args:
        results: The document of the configurations the run measured.
        source: The line under the heading that says where the counts come from and what stores them.

    Returns:
        The tables of `render`, under a heading that names the run as the source of the counts.
    """
    return _page('Benchmark run', source, results)


def _field(record: Mapping[str, object], name: str) -> object:
    if name not in record:
        raise ValueError(f'the case lacks the field {name}')
    return record[name]


def _string(record: Mapping[str, object], name: str) -> str:
    value = _field(record, name)
    if not isinstance(value, str):
        raise ValueError(f'{name} must be a string')
    return value


def _list(record: Mapping[str, object], name: str) -> list[object]:
    value = _field(record, name)
    if not isinstance(value, list):
        raise ValueError(f'{name} must be a list')
    return value


def _secret(value: object, number: int, length: int) -> tuple[int, int, str]:
    if not (
        isinstance(value, list)
        and len(value) == 3
        and all(type(item) is int for item in value[:2])
        and isinstance(value[2], str)
    ):
        raise ValueError(f'secret {number} must be [start, end, kind] with two integers and a string')
    start, end, kind = value
    if not (start >= 0 and end <= length):
        raise ValueError(f'secret {number} lies outside the text of {length} characters')
    if start >= end:
        raise ValueError(f'secret {number} starts at or after its end')
    return start, end, kind


def _case(line: str) -> Case:
    try:
        record = json.loads(line)
    except json.JSONDecodeError as error:
        raise ValueError(f'the line is not valid JSON: {error.msg} at column {error.colno}') from None
    if not isinstance(record, dict):
        raise ValueError('the line is not a JSON object')
    identifier, language, category, text = (_string(record, name) for name in ('id', 'language', 'category', 'text'))
    secrets: list[tuple[int, int, str]] = []
    for number, value in enumerate(_list(record, 'secrets'), start=1):
        secret = _secret(value, number, len(text))
        if secrets and secret[0] < secrets[-1][1]:
            raise ValueError(f'secret {number} starts before the end of secret {number - 1}')
        secrets.append(secret)
    return Case(identifier, language, category, text, secrets)


def load_cases(path: Path) -> list[Case]:
    """Read labeled cases from a JSON Lines file, checking each before it is scored.

    Each non-blank line is a JSON object with the fields of `Case`: `id`, `language`, `category` and
    `text` as strings, and `secrets` as a list of `[start, end, kind]` with code-point offsets into the
    text, each secret inside the text, starting before its end, sorted and disjoint.

    Args:
        path: The file.

    Returns:
        The cases, in file order.

    Raises:
        CasesError: When the file cannot be read, holds no case, or a line breaks the rules above; the
            message names the line and never quotes its text.
    """
    try:
        data = path.read_bytes()
    except OSError as error:
        raise CasesError(f'{path}: the file cannot be read: {error.strerror}') from None
    cases: list[Case] = []
    for number, raw in enumerate(data.split(b'\n'), start=1):
        try:
            line = raw.decode('utf-8')
        except UnicodeDecodeError:
            raise CasesError(f'{path}:{number}: the line is not UTF-8') from None
        if not line.strip():
            continue
        try:
            cases.append(_case(line))
        except ValueError as error:
            raise CasesError(f'{path}:{number}: {error}') from None
    if not cases:
        raise CasesError(f'{path}: the file holds no case')
    return cases
