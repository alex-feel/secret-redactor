"""The benchmark runner: build the cases, run configurations over them, score them and keep the counts.

`python -m benchmark run --config NAME` generates the cases from `--seed` and `--size`, or reads a
labeled JSON Lines file named by `--cases`, runs each named configuration over them and prints the
time taken and the tables of the counts, under a heading that names the run as their source. For
each case the runner redacts the text once, takes the findings as the predicted spans, and redacts
the redacted text again to see whether a second pass changes it. Besides the metrics of
`benchmark.score` it counts, for the negative cases, how many each stage flagged.

`--write` stores the counts of the configurations run in `results.json` next to this module, keeping
the other configurations stored there, and renders `results.md` from that file. `--check` compares
the counts with `results.json` and exits with status 1 when any differs, listing every difference.
Both take only the configurations of the results table, `configs.CHECKED`.
Usage errors exit with status 2, and so does a configuration that cannot be built: an extra it needs
is not installed, its model directory does not hold the model's files, or the model there is one a
model stage cannot be built from, such as a model whose tokenizer is not a fast tokenizer. The time
taken is printed, never stored.
"""

import argparse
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
from typing import TextIO

from benchmark import configs
from benchmark.configs import UsageError
from benchmark.generate import CATEGORIES
from benchmark.generate import DEFAULT_SEED
from benchmark.generate import DEFAULT_SIZE
from benchmark.generate import LANGUAGES
from benchmark.generate import Case
from benchmark.generate import generate
from benchmark.score import DEFAULT_CAUGHT_FRACTION
from benchmark.score import Counts
from benchmark.score import Prediction
from benchmark.score import Score
from benchmark.score import score
from secret_redactor import ConfigurationError
from secret_redactor import ModelFilesError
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
    """

    score: Score
    flagged_by_stage: dict[tuple[str, str], dict[str, int]]
    seconds: float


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
    flagged: dict[tuple[str, str], Counter[str]] = {}
    for case in cases:
        prediction, stages = predict(redactor, case.text)
        predictions.append(prediction)
        if not case.secrets and stages:
            flagged.setdefault((case.category, case.language), Counter()).update(stages)
    seconds = time.perf_counter() - started
    by_stage = {group: dict(sorted(counter.items())) for group, counter in flagged.items()}
    return Measurement(score(cases, predictions), by_stage, seconds)


def _group_order(group: tuple[str, str]) -> tuple[int, str, int, str]:
    category, language = group
    known = len(CATEGORY_ORDER)
    category_rank = CATEGORY_ORDER.index(category) if category in CATEGORY_ORDER else known
    language_rank = LANGUAGES.index(language) if language in LANGUAGES else len(LANGUAGES)
    return category_rank, category, language_rank, language


def _groups(measurement: Measurement) -> list[dict[str, Any]]:
    groups: list[dict[str, Any]] = []
    for group in sorted(measurement.score.groups, key=_group_order):
        category, language = group
        counts = asdict(measurement.score.groups[group])
        stages = measurement.flagged_by_stage.get(group, {})
        groups.append({'category': category, 'language': language, **counts, 'flagged_by_stage': stages})
    return groups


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
        'configurations': {name: _groups(measurement) for name, measurement in measurements.items()},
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


def _counts(group: Mapping[str, Any]) -> Counts:
    return Counts(**{field: group[field] for field in Counts.__dataclass_fields__})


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


def _cells(counts: Counts) -> list[str]:
    numbers = [counts.cases, counts.caught, counts.fully_masked, counts.partial, counts.missed, counts.flagged]
    return [
        *map(str, numbers),
        f'{counts.leak_percent:.2f}',
        f'{counts.over_masking_percent:.2f}',
        str(counts.second_pass_changes),
        str(counts.placeholders_reported),
    ]


def _table(header: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    lines = [f'| {" | ".join(header)} |', f'|{" --- |" * len(header)}']
    lines.extend(f'| {" | ".join(row)} |' for row in rows)
    return lines


def _stages(stages: Counter[str]) -> str:
    return ', '.join(f'{stage} {count}' for stage, count in sorted(stages.items())) or 'none'


def _configuration(name: str, groups: list[dict[str, Any]]) -> list[str]:
    known = configs.CONFIGURATIONS.get(name)
    lines = [f'## {name}', '']
    if known is not None:
        lines.extend([f'Runs {known.description}.', ''])
    by_category = _sums(groups, 'category')
    lines.extend([f'### {name} by category', ''])
    lines.extend(_table(('Category', *_COLUMNS), ([category, *_cells(c)] for category, (c, _) in by_category.items())))
    lines.extend(['', f'### {name} by language', ''])
    rows = ([language, *_cells(c)] for language, (c, _) in sorted(_sums(groups, 'language').items(), key=_language))
    lines.extend(_table(('Language', *_COLUMNS), rows))
    lines.extend(['', f'### {name}: flagged negative cases by stage', ''])
    negatives = [(category, c, stages) for category, (c, stages) in by_category.items() if c.negatives]
    rows = ([category, str(c.negatives), str(c.flagged), _stages(stages)] for category, c, stages in negatives)
    lines.extend(_table(('Category', 'Negatives', 'Flagged', 'Flagged by stage'), rows))
    return [*lines, '']


def _language(item: tuple[str, object]) -> tuple[int, str]:
    language = item[0]
    return (LANGUAGES.index(language) if language in LANGUAGES else len(LANGUAGES), language)


def _cases(count: int) -> str:
    return f'{count} case' if count == 1 else f'{count} cases'


def _page(title: str, source: str, results: Document) -> str:
    if results['seed'] is None:
        cases = f'- Cases: {_cases(results["size"])} from a labeled file'
    else:
        cases = f'- Generated cases: seed {results["seed"]}, {_cases(results["size"])}'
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
    totals = {name: sum(map(_counts, groups), Counts()) for name, groups in results['configurations'].items()}
    lines.extend(_table(('Configuration', *_COLUMNS), ([name, *_cells(c)] for name, c in totals.items())))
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


def render_measured(results: Document) -> str:
    """Render the tables of a run's own measurements as Markdown, as the command prints them.

    Args:
        results: The document of the configurations the run measured.

    Returns:
        The tables of `render`, under a heading that names the run as the source of the counts.
    """
    source = (
        'The counts below were measured by this run; only `--write` stores them in `results.json`. '
        'The metrics are defined in `docs/benchmark.md`.'
    )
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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='python -m benchmark', description='Run the Secret Redactor benchmark.')
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('run', help='run configurations over the generated or given cases and score them')
    command.add_argument('--config', action='append', required=True, help=f'one of: {", ".join(configs.CONFIGURATIONS)}')
    command.add_argument('--model-dir', type=Path, help='the model directory of a configuration that runs a model')
    command.add_argument('--label', action='append', default=[], help='LABEL=KIND, for the transformers configuration')
    command.add_argument('--seed', type=int, default=DEFAULT_SEED, help='the seed the cases are generated from')
    command.add_argument('--size', type=int, default=DEFAULT_SIZE, help='the number of generated cases')
    command.add_argument('--cases', type=Path, help='score a labeled JSON Lines file instead of generated cases')
    stored = command.add_mutually_exclusive_group()
    stored.add_argument('--write', action='store_true', help='store the counts in results.json and render results.md')
    stored.add_argument('--check', action='store_true', help='exit with status 1 when the counts differ from results.json')
    return parser


def _read(path: Path) -> Document | None:
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding='utf-8', newline='\n')


def _run(arguments: argparse.Namespace, results_dir: Path, out: TextIO) -> int:
    if arguments.cases is not None and (arguments.write or arguments.check):
        raise UsageError('--cases scores a labeled file; --write and --check apply to the generated cases only')
    for name in arguments.config:
        if name not in configs.CONFIGURATIONS:
            raise UsageError(f'unknown configuration {name!r}; known: {", ".join(configs.CONFIGURATIONS)}')
        if (arguments.write or arguments.check) and name not in configs.CHECKED:
            action = '--write stores' if arguments.write else '--check compares'
            raise UsageError(
                f'the {name} configuration is not part of the results table; {action} only {", ".join(configs.CHECKED)}'
            )
        if configs.CONFIGURATIONS[name].needs_model and arguments.model_dir is None:
            raise UsageError(f'the {name} configuration runs a model: pass --model-dir')
    labels = configs.parse_labels(arguments.label)
    stored = _read(results_dir / 'results.json')
    if arguments.check:
        if stored is None:
            raise UsageError(f'there is no results.json in {results_dir} to check against')
        if (stored['seed'], stored['size']) != (arguments.seed, arguments.size):
            raise UsageError(f'results.json holds seed {stored["seed"]} and size {stored["size"]}; check with those')
    cases = generate(arguments.seed, arguments.size) if arguments.cases is None else load_cases(arguments.cases)
    measurements: dict[str, Measurement] = {}
    for name in arguments.config:
        with configs.open_redactor(name, arguments.model_dir, labels) as redactor:
            measurements[name] = measurement = measure(redactor, cases)
        per_case = 1000 * measurement.seconds / max(len(cases), 1)
        print(f'{name}: {_cases(len(cases))} in {measurement.seconds:.1f} s, {per_case:.1f} ms per case', file=out)
    seed = arguments.seed if arguments.cases is None else None
    measured = document(measurements, seed=seed, size=len(cases))
    print(render_measured(measured), file=out)
    if arguments.write:
        merged = merge(stored, measured)
        _write(results_dir / 'results.json', dump(merged))
        _write(results_dir / 'results.md', render(merged))
        print(f'wrote results.json and results.md in {results_dir}', file=out)
    if arguments.check and stored is not None:
        if (stored['platform'], stored['python']) != (measured['platform'], measured['python']):
            print(f'results.json was measured on {stored["platform"]}, {stored["python"]}', file=out)
        lines = differences(stored, measured, arguments.config)
        if lines:
            print('The counts differ from results.json:', *lines, sep='\n', file=out)
            return 1
        print('The counts match results.json.', file=out)
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    results_dir: Path = RESULTS_DIR,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Run the command line.

    Args:
        argv: The arguments; the process's arguments when omitted.
        results_dir: The directory holding `results.json` and `results.md`.
        out: Where scores and timings go; standard output when omitted.
        err: Where usage errors go; standard error when omitted.

    Returns:
        0 on success, 1 when `--check` found a difference, 2 on a usage error, a missing extra, or a
        model directory or configuration a model stage cannot be built from.
    """
    arguments = _parser().parse_args(argv)
    try:
        return _run(arguments, results_dir, out or sys.stdout)
    except (UsageError, CasesError, ModelFilesError, ConfigurationError) as error:
        print(f'error: {error}', file=err or sys.stderr)
        return 2
