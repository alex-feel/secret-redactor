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
Both take only the configurations of the results table, `configs.CHECKED`, on the generated cases.
`--variant like-for-like` runs the configurations on the generated cases with reserved hosts and `eyJ`
JWT values (`benchmark.variant`), and `--rule-tests DUMP` on another tool's own rule tests
(`benchmark.rule_tests`). `--record` stores each configuration run on one of these sets, the generated
cases included, as the row `<config>@<set>` of `comparison.json`, with the commit named by
`--library-commit`, and `--check-record` compares the rows with that file and exits with status 1 when
any differs (`benchmark.comparison`); neither reads or writes `results.json`. A row on the rule tests is
recorded only after a row of the tool, whose commit the dump must come from. `python -m benchmark
external` scores a command that redacts standard input on the same sets and stores its row the same way
(`benchmark.external`). The `--record` that stores the last row of the comparison page also writes the
page, `comparison.md`, and `python -m benchmark render-comparison` writes it again from `comparison.json`
alone, measuring nothing (`benchmark.comparison_page`).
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

from benchmark import comparison
from benchmark import comparison_page
from benchmark import configs
from benchmark import external
from benchmark.configs import UsageError
from benchmark.generate import CATEGORIES
from benchmark.generate import LANGUAGES
from benchmark.generate import Case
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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='python -m benchmark', description='Run the Secret Redactor benchmark.')
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('run', help='run configurations over the generated or given cases and score them')
    command.add_argument('--config', action='append', required=True, help=f'one of: {", ".join(configs.CONFIGURATIONS)}')
    command.add_argument('--model-dir', type=Path, help='the model directory of a configuration that runs a model')
    command.add_argument('--label', action='append', default=[], help='LABEL=KIND, for the transformers configuration')
    comparison.add_set_options(command)
    command.add_argument('--library-commit', metavar='SHA', help='the commit of the library, for --record and --check-record')
    stored = command.add_mutually_exclusive_group()
    stored.add_argument('--write', action='store_true', help='store the counts in results.json and render results.md')
    stored.add_argument('--check', action='store_true', help='exit with status 1 when the counts differ from results.json')
    record = 'store each configuration as the row CONFIG@SET in comparison.json'
    stored.add_argument('--record', action='store_true', help=record)
    check = 'exit with status 1 when a row differs from comparison.json'
    stored.add_argument('--check-record', action='store_true', help=check)
    _external_options(commands.add_parser('external', help='score a command that redacts standard input over the cases'))
    render = 'render the comparison page from the stored comparison data, measuring nothing'
    commands.add_parser('render-comparison', help=render, description=render)
    return parser


def _external_options(command: argparse.ArgumentParser) -> None:
    command.add_argument('--tool', required=True, help='the name of the program the command runs')
    command.add_argument('--tool-version', required=True, help='its version, as stated by the caller')
    marker = 'an argument that makes the command write ZQXJ{n}JXQZ for each replaced value'
    command.add_argument('--marker-arg', action='append', default=[], metavar='ARG', help=marker)
    plain = 'the text the command writes in place of a value without the marker arguments'
    command.add_argument('--plain-replacement', metavar='TEXT', help=plain)
    command.add_argument('--ok-status', type=int, action='append', metavar='N', help='an exit status of success (default 0)')
    command.add_argument('--timeout', type=float, default=60.0, help='the seconds one call may take')
    command.add_argument('--workers', type=int, default=4, help='the calls run at once')
    union = 'unite the spans of each case with those of a configuration on the same text'
    command.add_argument('--union-with', metavar='CONFIG', help=union)
    command.add_argument('--model-dir', type=Path, help='the model directory of a configuration that runs a model')
    comparison.add_set_options(command)
    path = 'one argument holding {path}, given with the file path of each rule test that sets one'
    command.add_argument('--path-arg', metavar='ARG', help=path)
    for field in external.TOOL_ARGUMENTS:
        name = field.replace('_', '-')
        command.add_argument(f'--tool-{name}', help=f'the {name.replace("-", " ")} of the program, for --record')
    command.add_argument('--library-commit', metavar='SHA', help='the commit of the library, for --record and --check-record')
    stored = command.add_mutually_exclusive_group()
    stored.add_argument('--record', metavar='ROW', help='store the row under this id in comparison.json')
    stored.add_argument('--check-record', metavar='ROW', help='exit with status 1 when the row differs from comparison.json')
    command.add_argument('program', nargs='*', metavar='COMMAND', help='after --: the command and its own arguments')


def _read(path: Path) -> Document | None:
    return json.loads(path.read_text(encoding='utf-8')) if path.exists() else None


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding='utf-8', newline='\n')


def _run(arguments: argparse.Namespace, results_dir: Path, out: TextIO) -> int:
    if arguments.cases is not None and (arguments.write or arguments.check):
        raise UsageError('--cases scores a labeled file; --write and --check apply to the generated cases only')
    if (arguments.variant or arguments.rule_tests) and (arguments.write or arguments.check):
        raise UsageError('--write and --check apply to the generated cases only; --record stores the rows of other sets')
    rows = arguments.record or arguments.check_record
    if rows and arguments.cases is not None:
        raise UsageError('--cases scores a labeled file; --record and --check-record store rows of a set of the benchmark')
    if rows and arguments.library_commit is None:
        raise UsageError('--record and --check-record name the commit of the library: pass --library-commit')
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
    stored = _read(results_dir / 'results.json') if arguments.write or arguments.check else None
    if arguments.check:
        if stored is None:
            raise UsageError(f'there is no results.json in {results_dir} to check against')
        if (stored['seed'], stored['size']) != (arguments.seed, arguments.size):
            raise UsageError(f'results.json holds seed {stored["seed"]} and size {stored["size"]}; check with those')
    chosen = comparison.case_set(arguments, results_dir, tool_commit=None, out=out)
    cases = chosen.cases
    record = None
    if rows:
        record = comparison.recording(chosen, library_commit=arguments.library_commit, tool=None)
        comparison.prepare(results_dir, record, storing=arguments.record)
    measurements: dict[str, Measurement] = {}
    for name in arguments.config:
        with configs.open_redactor(name, arguments.model_dir, labels) as redactor:
            measurements[name] = measurement = measure(redactor, cases)
        per_case = 1000 * measurement.seconds / max(len(cases), 1)
        print(f'{name}: {_cases(len(cases))} in {measurement.seconds:.1f} s, {per_case:.1f} ms per case', file=out)
    measured = document(measurements, seed=chosen.seed, size=len(cases))
    print(render_measured(measured, MEASURED_SOURCE if record is None else comparison.MEASURED_SOURCE), file=out)
    if record is not None:
        stored_rows = {
            f'{name}@{record.set_name}': comparison.row(
                record, {'configuration': name}, measurement, measurement.score.total().second_pass_changes
            )
            for name, measurement in measurements.items()
        }
        if arguments.record:
            return comparison_page.publish(results_dir, comparison.save(results_dir, record, stored_rows, out), out)
        return comparison.check(results_dir, record, stored_rows, out)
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
        results_dir: The directory holding `results.json`, `results.md` and `comparison.json`.
        out: Where scores and timings go; standard output when omitted.
        err: Where usage errors go; standard error when omitted.

    Returns:
        0 on success, 1 when `--check` or `--check-record` found a difference or a call of `external`
        failed, 2 on a usage error, a failed control of `external`, a missing extra, or a model
        directory or configuration a model stage cannot be built from.
    """
    arguments = _parser().parse_args(argv)
    try:
        if arguments.command == 'external':
            return external.main(arguments, results_dir, out or sys.stdout)
        if arguments.command == 'render-comparison':
            return comparison_page.rerender(results_dir, out or sys.stdout)
        return _run(arguments, results_dir, out or sys.stdout)
    except (UsageError, CasesError, ModelFilesError, ConfigurationError) as error:
        print(f'error: {error}', file=err or sys.stderr)
        return 2
