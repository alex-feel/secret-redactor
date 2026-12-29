"""The comparison data: rows of another redactor and of the library's own configurations, kept in one file.

`comparison.json`, next to this module, holds every row a comparison page reads. `python -m benchmark
external --record ROW` stores the row of a command, and `python -m benchmark run --record` stores each
named configuration as the row `<config>@<set>`; `--check-record` measures the same rows again and lists
every difference from the stored ones. The file holds six blocks:

- `settings`: seed, size, caught fraction, platform and Python, in the form `results.json` holds them.
- `library`: the version of the installed package and the commit given with `--library-commit`.
- `date`: the UTC date of the latest `--record`, as `YYYY-MM-DD`; `--check-record` does not compare it.
- `tool`: the other tool's name, version, source repository, tag, commit, license, how it was installed and
  the SHA-256 of its binary; null until a row of a command is recorded.
- `sets`: per set of cases, what a page needs to know of it without generating it: for `generated`, the
  category and language of each case in case order, written `category/language`.
- `rows`: per row id, the set, what ran (a command with its arguments, its marker arguments apart, or a
  configuration, or both for a union), the groups in the form of `results.json`, one outcome letter per
  case in the order of the set, and the second-pass changes, or null where they are undefined.

The outcome letters are `f` fully masked, `c` caught, `p` partial and `m` missed for a case holding a
secret, and `x` replaced in and `-` left clean for a case holding none. No case text and no span offset is
stored. A `--record` replaces the row it names and keeps the others, and it refuses a run whose settings,
library, tool or set differ from the stored ones, so rows measured under two settings never share a file.
"""

from __future__ import annotations

import datetime
import json
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import TextIO

import secret_redactor
from benchmark import run
from benchmark.configs import UsageError
from benchmark.generate import Case
from benchmark.score import Prediction
from benchmark.score import score_case

FILE_NAME = 'comparison.json'
"""The data file, in the results directory."""

BLOCKS = ('settings', 'library', 'date', 'tool', 'sets', 'rows')
"""The blocks of the data file, in their order."""

TOOL_FIELDS = ('name', 'version', 'source', 'tag', 'commit', 'license', 'install', 'binary_digest')
"""The fields of the tool block."""

PAGE_ROWS = (
    'betterleaks',
    'betterleaks+model',
    'rules@generated',
    'model@generated',
    'default@generated',
    'betterleaks@like-for-like',
    'rules@like-for-like',
    'model@like-for-like',
    'default@like-for-like',
    'betterleaks@rule-tests',
    'rules@rule-tests',
    'default@rule-tests',
)
"""The rows the comparison page reads, in the order the data file keeps them."""

MEASURED_SOURCE = (
    'The counts below were measured by this run; only `--record` stores them in `comparison.json`. '
    'The metrics are defined in `docs/benchmark.md`.'
)
"""The source line of the printed tables of a run that can store rows."""

type Document = dict[str, Any]
"""A comparison document, as `comparison.json` holds it."""

type Row = dict[str, Any]
"""One stored row."""


@dataclass(frozen=True, slots=True)
class Recording:
    """What a run that stores or checks rows measured them under.

    Attributes:
        settings: The settings block of the run.
        library: The library block: the installed version and the commit given.
        tool: The tool fields the run was given, a field not given as None; None for a run of library
            configurations, which names no tool.
        set_name: The name of the set of cases.
        set_entry: What the set's entry in `sets` holds for these cases.
        cases: The cases, which name the case of a differing outcome letter.
    """

    settings: dict[str, Any]
    library: dict[str, str]
    tool: dict[str, str | None] | None
    set_name: str
    set_entry: dict[str, Any]
    cases: tuple[Case, ...]


def generated(cases: Sequence[Case], *, seed: int, library_commit: str, tool: dict[str, str | None] | None) -> Recording:
    """Describe a run on generated cases.

    Args:
        cases: The generated cases.
        seed: The seed they were generated from.
        library_commit: The commit of the library, as given with `--library-commit`.
        tool: The tool fields given, or None for library configurations.

    Returns:
        The recording, whose set entry holds the category and language of each case in case order.
    """
    settings = {field: value for field, value in run.document({}, seed=seed, size=len(cases)).items() if field in run.SETTINGS}
    library = {'version': secret_redactor.__version__, 'commit': library_commit}
    entry = {'cases': [f'{case.category}/{case.language}' for case in cases]}
    return Recording(settings, library, tool, 'generated', entry, tuple(cases))


def letter(case: Case, prediction: Prediction) -> str:
    """Give a case's outcome letter.

    Args:
        case: The labeled case.
        prediction: What was replaced in it.

    Returns:
        `f`, `c`, `p` or `m` for a case holding a secret, `x` or `-` for a case holding none.
    """
    counts = score_case(case, prediction)
    if counts.negatives:
        return 'x' if counts.flagged else '-'
    if counts.fully_masked:
        return 'f'
    if counts.caught:
        return 'c'
    return 'p' if counts.partial else 'm'


def row(recording: Recording, ran: Mapping[str, Any], measurement: run.Measurement, second_pass: int | None) -> Row:
    """Build the stored row of a measurement.

    Args:
        recording: The run the row was measured in.
        ran: What ran: a command, a configuration, or both.
        measurement: The measurement, holding the prediction of each case.
        second_pass: The second-pass changes, or None where they are undefined.

    Returns:
        The row.
    """
    letters = ''.join(map(letter, recording.cases, measurement.predictions))
    return {
        'set': recording.set_name,
        'ran': dict(ran),
        'groups': run.groups(measurement),
        'letters': letters,
        'second_pass': second_pass,
    }


def read(results_dir: Path) -> Document | None:
    """Read the stored comparison document.

    Args:
        results_dir: The directory holding `comparison.json`.

    Returns:
        The document, or None when there is none.

    Raises:
        UsageError: When the file is not a JSON object holding every block.
    """
    path = results_dir / FILE_NAME
    if not path.exists():
        return None
    try:
        document = json.loads(path.read_text(encoding='utf-8'))
    except json.JSONDecodeError as error:
        raise UsageError(f'{path} is not JSON: {error.msg} at line {error.lineno}') from None
    if not (isinstance(document, dict) and all(block in document for block in BLOCKS)):
        raise UsageError(f'{path} is not a comparison document holding the blocks {", ".join(BLOCKS)}')
    stored: Document = document
    return stored


def _refusal(what: str, stored: object, measured: object) -> str:
    return (
        f'{FILE_NAME} holds {what} {stored!r} and this run {measured!r}; '
        f'record every row with the same {what}, or start from no {FILE_NAME}'
    )


def refuse(stored: Document | None, recording: Recording) -> None:
    """Refuse a recording that cannot share the stored document.

    Args:
        stored: The stored document, or None when there is none.
        recording: The run that would store rows.

    Raises:
        UsageError: When a setting, the library version or commit, a tool field or the entry of the set
            differs from what is stored.
    """
    if stored is None:
        return
    for field, value in recording.settings.items():
        if stored['settings'].get(field) != value:
            raise UsageError(_refusal(field, stored['settings'].get(field), value))
    for field, value in recording.library.items():
        if stored['library'].get(field) != value:
            raise UsageError(_refusal(f'library {field}', stored['library'].get(field), value))
    if recording.tool is not None and stored['tool'] is not None:
        for field, value in recording.tool.items():
            if stored['tool'].get(field) != value:
                raise UsageError(_refusal(f'tool {field}', stored['tool'].get(field), value))
    entry = stored['sets'].get(recording.set_name)
    if entry is not None and entry != recording.set_entry:
        raise UsageError(_refusal(f'the set {recording.set_name}', 'with other cases', 'with these'))


def _ordered(rows: Mapping[str, Row]) -> dict[str, Row]:
    known = [name for name in PAGE_ROWS if name in rows]
    return {name: rows[name] for name in [*known, *sorted(set(rows) - set(known))]}


def store(stored: Document | None, recording: Recording, rows: Mapping[str, Row], today: str) -> Document:
    """Store rows in the comparison document, keeping the other rows.

    Args:
        stored: The stored document, or None when there is none.
        recording: The run the rows were measured in, accepted by `refuse`.
        rows: The measured rows, by id.
        today: The date to store.

    Returns:
        The document with these rows in place of any stored under the same ids.
    """
    tool = stored['tool'] if stored is not None else None
    if recording.tool is not None:
        tool = dict(recording.tool)
    sets = {**(stored['sets'] if stored is not None else {}), recording.set_name: recording.set_entry}
    kept = stored['rows'] if stored is not None else {}
    return {
        'settings': recording.settings,
        'library': recording.library,
        'date': today,
        'tool': tool,
        'sets': sets,
        'rows': _ordered({**kept, **rows}),
    }


def _differ(where: str, stored: object, measured: object) -> list[str]:
    return [] if stored == measured else [f'{where}: {FILE_NAME} {stored!r}, measured {measured!r}']


def _group_lines(name: str, stored: Sequence[Mapping[str, Any]], measured: Sequence[Mapping[str, Any]]) -> list[str]:
    old = {(group['category'], group['language']): group for group in stored}
    new = {(group['category'], group['language']): group for group in measured}
    lines: list[str] = []
    for key in [*old, *(key for key in new if key not in old)]:
        where = f'{name} {key[0]}/{key[1]}'
        if key not in new:
            lines.append(f'{where}: in {FILE_NAME}, not measured')
        elif key not in old:
            lines.append(f'{where}: measured, not in {FILE_NAME}')
        else:
            fields = [*old[key], *(field for field in new[key] if field not in old[key])]
            lines.extend(
                f'{where} {field}: {FILE_NAME} {old[key].get(field)}, measured {new[key].get(field)}'
                for field in fields
                if old[key].get(field) != new[key].get(field)
            )
    return lines


def _row_lines(name: str, stored: Row, measured: Row, cases: Sequence[Case]) -> list[str]:
    lines = _differ(f'{name} set', stored.get('set'), measured['set'])
    lines += _differ(f'{name} ran', stored.get('ran'), measured['ran'])
    lines += _differ(f'{name} second_pass', stored.get('second_pass'), measured['second_pass'])
    lines += _group_lines(name, stored.get('groups', []), measured['groups'])
    old, new = str(stored.get('letters', '')), measured['letters']
    if len(old) != len(new):
        lines.append(f'{name} letters: {FILE_NAME} {len(old)} cases, measured {len(new)}')
    else:
        lines.extend(
            f'{name} case {case.id}: {FILE_NAME} {was}, measured {now}'
            for case, was, now in zip(cases, old, new, strict=True)
            if was != now
        )
    return lines


def differences(stored: Document, recording: Recording, rows: Mapping[str, Row]) -> list[str]:
    """List every way measured rows differ from the stored document, the date aside.

    Args:
        stored: The stored document.
        recording: The run the rows were measured in.
        rows: The measured rows, by id.

    Returns:
        One line per differing setting, library field, given tool field, set entry, row field, count of
        a group and outcome letter, and per row not stored; empty when everything matches.
    """
    lines: list[str] = []
    for field, value in recording.settings.items():
        lines += _differ(f'settings {field}', stored['settings'].get(field), value)
    for field, value in recording.library.items():
        lines += _differ(f'library {field}', stored['library'].get(field), value)
    if recording.tool is not None:
        tool = stored['tool'] or {}
        for field, value in recording.tool.items():
            if value is not None:
                lines += _differ(f'tool {field}', tool.get(field), value)
    if stored['sets'].get(recording.set_name) != recording.set_entry:
        lines.append(f'sets {recording.set_name}: {FILE_NAME} holds other cases than this run')
    for name, measured in rows.items():
        if name not in stored['rows']:
            lines.append(f'{name}: not in {FILE_NAME}')
        else:
            lines += _row_lines(name, stored['rows'][name], measured, recording.cases)
    return lines


def missing(document: Document) -> list[str]:
    """Name the rows of the page that the document does not hold yet.

    Args:
        document: The comparison document.

    Returns:
        The missing rows, in page order.
    """
    return [name for name in PAGE_ROWS if name not in document['rows']]


def prepare(results_dir: Path, recording: Recording, *, storing: bool) -> None:
    """Refuse a run of `--record` or `--check-record` before it measures anything.

    Args:
        results_dir: The directory holding `comparison.json`.
        recording: The run that would store or check rows.
        storing: Whether the run stores its rows, as `--record`, or checks them, as `--check-record`.

    Raises:
        UsageError: When a stored document refuses the rows to store, or there is none to check against.
    """
    stored = read(results_dir)
    if storing:
        refuse(stored, recording)
    elif stored is None:
        raise UsageError(f'there is no {FILE_NAME} in {results_dir} to check against')


def save(results_dir: Path, recording: Recording, rows: Mapping[str, Row], out: TextIO) -> int:
    """Store measured rows in `comparison.json`, as `--record` does.

    A stored document that `read` or `refuse` refuses is left as it is, and the refusal reaches the caller.

    Args:
        results_dir: The directory holding `comparison.json`.
        recording: The run the rows were measured in.
        rows: The measured rows, by id.
        out: Where the command reports what it wrote.

    Returns:
        0.
    """
    stored = read(results_dir)
    refuse(stored, recording)
    today = datetime.datetime.now(datetime.UTC).date().isoformat()
    document = store(stored, recording, rows, today)
    (results_dir / FILE_NAME).write_text(run.dump(document), encoding='utf-8', newline='\n')
    print(f'wrote {FILE_NAME} in {results_dir}', file=out)
    absent = missing(document)
    if absent:
        print(f'The page is not written: the rows {", ".join(absent)} are not stored yet.', file=out)
    return 0


def check(results_dir: Path, recording: Recording, rows: Mapping[str, Row], out: TextIO) -> int:
    """Compare measured rows with `comparison.json`, as `--check-record` does.

    Args:
        results_dir: The directory holding `comparison.json`.
        recording: The run the rows were measured in.
        rows: The measured rows, by id.
        out: Where the differences go.

    Returns:
        0 when everything matches, 1 when anything differs.

    Raises:
        UsageError: When there is no `comparison.json`, or as `read` raises.
    """
    stored = read(results_dir)
    if stored is None:
        raise UsageError(f'there is no {FILE_NAME} in {results_dir} to check against')
    lines = differences(stored, recording, rows)
    if lines:
        print(f'The rows differ from {FILE_NAME}:', *lines, sep='\n', file=out)
        return 1
    print(f'Every row matches {FILE_NAME}.', file=out)
    return 0
