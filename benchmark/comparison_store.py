"""Storing rows in `comparison.json` and checking measured rows against it.

`save` stores the rows of a `--record`, `check` lists every way the rows of a `--check-record` differ
from the stored ones, the date aside, and `prepare` refuses either run before it measures anything. A
`--record` replaces the row it names and keeps the others, and it refuses a run whose settings, library,
tool or set differ from the stored ones, so rows measured under two settings never share a file; a run
on the rule tests is held to the caught fraction, the platform and the Python version.
"""

from __future__ import annotations

import datetime
import json
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from typing import TextIO

from benchmark import run
from benchmark.comparison import PAGE_ROWS
from benchmark.comparison import Document
from benchmark.comparison import Recording
from benchmark.comparison import Row
from benchmark.configs import UsageError
from benchmark.generate import Case

FILE_NAME = 'comparison.json'
"""The data file, in the results directory."""

BLOCKS = ('settings', 'library', 'date', 'tool', 'sets', 'rows')
"""The blocks of the data file, in their order."""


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
        if field in stored['settings'] and stored['settings'][field] != value:
            raise UsageError(_refusal(field, stored['settings'][field], value))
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
    merged = {**(stored['settings'] if stored is not None else {}), **recording.settings}
    return {
        'settings': {field: merged[field] for field in run.SETTINGS if field in merged},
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


def _per_case(where: str, old: Sequence[object] | None, new: Sequence[object] | None, cases: Sequence[Case]) -> list[str]:
    if old is None or new is None:
        if old is new:
            return []
        return [f'{where}: in {FILE_NAME}, not measured' if new is None else f'{where}: measured, not in {FILE_NAME}']
    if len(old) != len(new):
        return [f'{where}: {FILE_NAME} {len(old)} cases, measured {len(new)}']
    return [
        f'{where} case {case.id}: {FILE_NAME} {was}, measured {now}'
        for case, was, now in zip(cases, old, new, strict=True)
        if was != now
    ]


def _row_lines(name: str, stored: Row, measured: Row, recording: Recording) -> list[str]:
    lines = _differ(f'{name} set', stored.get('set'), measured['set'])
    lines += _differ(f'{name} ran', stored.get('ran'), measured['ran'])
    lines += _differ(f'{name} second_pass', stored.get('second_pass'), measured['second_pass'])
    lines += _group_lines(name, stored.get('groups', []), measured['groups'])
    lines += _per_case(name, str(stored.get('letters', '')), measured['letters'], recording.cases)
    if recording.tests is not None:
        with_path = [case for case, path in zip(recording.cases, recording.tests.paths, strict=True) if path is not None]
        lines += _per_case(f'{name} without_path', stored.get('without_path'), measured.get('without_path'), with_path)
        for field in ('classes', 'stages'):
            lines += _per_case(f'{name} {field}', stored.get(field), measured.get(field), recording.cases)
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
        if field in stored['settings']:
            lines += _differ(f'settings {field}', stored['settings'][field], value)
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
            lines += _row_lines(name, stored['rows'][name], measured, recording)
    return lines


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


def save(results_dir: Path, recording: Recording, rows: Mapping[str, Row], out: TextIO) -> Document:
    """Store measured rows in `comparison.json`, as `--record` does.

    A stored document that `read` or `refuse` refuses is left as it is, and the refusal reaches the caller.

    Args:
        results_dir: The directory holding `comparison.json`.
        recording: The run the rows were measured in.
        rows: The measured rows, by id.
        out: Where the command reports what it wrote.

    Returns:
        The stored document, from which `comparison_render.publish` writes the page.
    """
    stored = read(results_dir)
    refuse(stored, recording)
    today = datetime.datetime.now(datetime.UTC).date().isoformat()
    document = store(stored, recording, rows, today)
    (results_dir / FILE_NAME).write_text(run.dump(document), encoding='utf-8', newline='\n')
    print(f'wrote {FILE_NAME} in {results_dir}', file=out)
    return document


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
