"""Scoring a command that redacts standard input: `python -m benchmark external -- COMMAND [ARG ...]`.

The command is run once per case with no shell, the case text encoded as UTF-8 on its standard input,
the caller's environment and a fresh empty temporary directory as its working directory. Its standard
output is read as bytes and decoded as strict UTF-8, and its standard error must stay empty.

The replaced spans are read back by aligning the output with the input. With `--marker-arg` the command
writes a marker for each replaced value: `ZQXJ`, digits or nothing, then `JXQZ`, markers with the same
digits standing for one value. The literal pieces between the markers must occur in the input in order,
the first a prefix and the last a suffix of it, each marker covering a non-empty span; the readings are
enumerated within a budget of search steps, and no reading, an exhausted budget, or two readings with
different spans is an error. Output with no marker must equal the input. With `--plain-replacement` as
well, every case with spans is run again without the marker arguments, and that output must equal the
input with the plain replacement at the spans; with the plain replacement alone, that text is the marker,
with no digits. A second pass sends the plain output, or the marker output when only markers are given,
through the command once more to see whether it changes.

Before the cases, two controls run: a text with no secret, holding Cyrillic letters and CRLF line ends,
must come back byte for byte, and a private-key block of the generated cases must come back with a
replaced span. A case text holding a marker half or the plain replacement is refused before any call.

On another tool's rule tests (`--rule-tests`), `--path-arg ARG` gives each call of a case whose test sets
a file path one more argument, ARG with `{path}` filled in by that path, after the command's own and the
marker arguments: the marker call, the cross-check and the second pass all carry it. Each such case is
run once more without it, aligned as the first call, and the outcome letter of that call is stored as
the case's letter without the path; that call has no cross-check and no second pass of its own.

A call that exits with a status outside `--ok-status`, gives no answer within `--timeout`, writes to
standard error or writes output that is not UTF-8, or whose output fails the alignment, is an error of its
case and never a miss, the call without the path included: a run with an error prints the errors and no
table, and stores nothing. `--union-with` unites each case's spans with those a configuration of the
benchmark finds on the same text, before and without the path alike; the second pass of such a row is
undefined.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import TextIO

from benchmark import case_sets
from benchmark import comparison
from benchmark import comparison_render
from benchmark import comparison_store
from benchmark import configs
from benchmark import run
from benchmark.configs import UsageError
from benchmark.generate import Case
from benchmark.generate import generate
from benchmark.score import Prediction
from benchmark.score import score
from secret_redactor._intervals import Interval

MARKER_OPEN = 'ZQXJ'
"""The first half of a marker."""

MARKER_CLOSE = 'JXQZ'
"""The second half of a marker."""

MARKER = re.compile(r'ZQXJ(\d*)JXQZ')
"""A marker: the two halves around digits or nothing."""

SEARCH_BUDGET = 200_000
"""The search steps the alignment of one output may take."""

IDENTITY_CONTROL = 'Сборка 1024 прошла, всё зелёное.\r\nThe build passed and the report is attached.\r\n'
"""The text with no secret that the command must give back byte for byte."""

TOOL_ARGUMENTS = {
    'source': 'tool_source',
    'tag': 'tool_tag',
    'commit': 'tool_commit',
    'license': 'tool_license',
    'install': 'tool_install',
    'binary_digest': 'tool_binary_digest',
}
"""The tool fields besides name and version, by the attribute of the parsed arguments that gives them."""


class AlignmentError(ValueError):
    """An output cannot be read as its input with spans replaced by markers."""


class CallError(Exception):
    """A call of the command failed; the message says how and on which call."""


def plain_marker(replacement: str) -> re.Pattern[str]:
    """Build the marker of a plain replacement text, which carries no digits.

    Args:
        replacement: The text the command writes in place of a value.

    Returns:
        A pattern matching the text literally.
    """
    return re.compile(re.escape(replacement))


def _starts(text: str, piece: str, start: int) -> list[int]:
    if not piece:
        return list(range(start, len(text) + 1))
    found: list[int] = []
    at = text.find(piece, start)
    while at != -1:
        found.append(at)
        at = text.find(piece, at + 1)
    return found


def _union(spans: Sequence[Interval]) -> list[Interval]:
    merged: list[Interval] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


class _Search:
    def __init__(self, text: str, pieces: Sequence[str], numbers: Sequence[str | None]) -> None:
        self.text = text
        self.pieces = pieces
        self.numbers = numbers
        self.budget = SEARCH_BUDGET
        self.readings: list[list[Interval]] = []

    def walk(self, index: int, position: int, spans: list[Interval], values: dict[str, str]) -> None:
        if len(self.readings) > 1 or self.budget <= 0:
            return
        self.budget -= 1
        piece, number = self.pieces[index + 1], self.numbers[index]
        last = index + 1 == len(self.pieces) - 1
        candidates = [len(self.text) - len(piece)] if last else _starts(self.text, piece, position + 1)
        for end in candidates:
            if end <= position or not self.text.startswith(piece, end):
                continue
            value = self.text[position:end]
            if number is not None and values.get(number, value) != value:
                continue
            step = [*spans, (position, end)]
            if last:
                self.readings.append(step)
                if len(self.readings) > 1:
                    return
            else:
                bound = values if number is None else {**values, number: value}
                self.walk(index + 1, end + len(piece), step, bound)


def align(text: str, output: str, marker: re.Pattern[str] = MARKER) -> list[Interval]:
    """Read the spans a command replaced from its output.

    Args:
        text: The input the command was given.
        output: What it wrote.
        marker: The marker it wrote for each replaced value; its first group, when it has one, holds the
            digits that make markers stand for one value.

    Returns:
        The replaced spans, as start and end offsets into the text, in order; empty when the output has
        no marker.

    Raises:
        AlignmentError: When the output has no marker and differs from the text, or when no reading,
            more than one reading with different spans, or no reading within the search budget exists.
    """
    tokens = list(marker.finditer(output))
    if not tokens:
        if output != text:
            raise AlignmentError('the output has no marker and differs from the text')
        return []
    pieces = [output[: tokens[0].start()]]
    pieces += [output[tokens[i].end() : tokens[i + 1].start()] for i in range(len(tokens) - 1)]
    pieces.append(output[tokens[-1].end() :])
    numbers = [(token.group(1) or None) if marker.groups else None for token in tokens]
    if not text.startswith(pieces[0]):
        raise AlignmentError('the output before the first marker is not a prefix of the text')
    search = _Search(text, pieces, numbers)
    search.walk(0, len(pieces[0]), [], {})
    if search.budget <= 0:
        raise AlignmentError('the search budget was exhausted')
    if not search.readings:
        raise AlignmentError('there is no reading of the output as the text with spans replaced')
    if len(search.readings) > 1 and _union(search.readings[0]) != _union(search.readings[1]):
        raise AlignmentError('there are two readings with different spans')
    spans = search.readings[0]
    if _rendered(text, spans, [token.group(0) for token in tokens]) != output:
        raise AlignmentError('the spans do not give the output back')
    return spans


def _rendered(text: str, spans: Sequence[Interval], markers: Sequence[str]) -> str:
    parts: list[str] = []
    last = 0
    for (start, end), marker in zip(spans, markers, strict=True):
        parts += [text[last:start], marker]
        last = end
    parts.append(text[last:])
    return ''.join(parts)


def render(text: str, spans: Sequence[Interval], replacement: str) -> str:
    """Write a text with each span replaced by a replacement text.

    Args:
        text: The text.
        spans: Disjoint spans, in order.
        replacement: The text that takes each span's place.

    Returns:
        The rendered text.
    """
    return _rendered(text, spans, [replacement] * len(spans))


@dataclass(frozen=True, slots=True)
class Command:
    """A command that redacts standard input, and how its calls are judged.

    Attributes:
        arguments: The command and its own arguments.
        marker_arguments: The arguments that make it write a marker for each replaced value.
        plain_replacement: The text it writes in place of a value without the marker arguments.
        ok_status: The exit statuses of a call that succeeded.
        timeout: The seconds a call may take.
        path_argument: The argument that gives a call a rule test's file path, holding `{path}` once, or None.
    """

    arguments: tuple[str, ...]
    marker_arguments: tuple[str, ...]
    plain_replacement: str | None
    ok_status: frozenset[int]
    timeout: float
    path_argument: str | None = None

    @property
    def marker(self) -> re.Pattern[str]:
        """The marker of the first call: the numbered marker, or the plain replacement without markers."""
        if self.marker_arguments or self.plain_replacement is None:
            return MARKER
        return plain_marker(self.plain_replacement)


@dataclass(frozen=True, slots=True)
class Outcome:
    """What the command did to one case.

    Attributes:
        spans: The replaced spans.
        second_pass_changed: Whether a second pass changed the output.
        without_path: For a case given a file path, the spans of the call without it; None otherwise.
    """

    spans: tuple[Interval, ...]
    second_pass_changed: bool
    without_path: tuple[Interval, ...] | None = None


class Runner:
    """Runs a command and counts its calls."""

    def __init__(self, command: Command) -> None:
        """Keep the command.

        Args:
            command: The command.
        """
        self.command = command
        self.calls = 0
        self._lock = threading.Lock()

    def call(self, extra: Sequence[str], data: bytes, which: str) -> bytes:
        """Run the command once.

        Args:
            extra: The arguments added after the command's own.
            data: Its standard input.
            which: The name of the call, for an error.

        Returns:
            Its standard output.

        Raises:
            CallError: When it cannot start, exits with a status outside `ok_status`, gives no answer
                within the timeout, or writes to standard error.
        """
        with self._lock:
            self.calls += 1
        arguments = [*self.command.arguments, *extra]
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
            try:
                done = subprocess.run(
                    arguments, input=data, capture_output=True, timeout=self.command.timeout, cwd=directory, check=False
                )
            except subprocess.TimeoutExpired:
                raise CallError(f'no answer within {self.command.timeout:g} s on {which}') from None
            except OSError as error:
                raise CallError(f'the command cannot start on {which}: {error.strerror}') from None
        if done.returncode not in self.command.ok_status:
            raise CallError(f'exit status {done.returncode} on {which}')
        if done.stderr:
            tail = done.stderr[-300:].decode('utf-8', 'replace')
            raise CallError(f'wrote to standard error on {which}: {tail!r}')
        return done.stdout

    def spans(self, text: str, output: bytes, which: str) -> list[Interval]:
        """Align an output with its input.

        Args:
            text: The input.
            output: The command's output.
            which: The name of the call, for an error.

        Returns:
            The replaced spans.

        Raises:
            CallError: When the output is not UTF-8 or cannot be aligned.
        """
        try:
            decoded = output.decode('utf-8')
        except UnicodeDecodeError:
            raise CallError(f'the output is not UTF-8 on {which}') from None
        try:
            return align(text, decoded, self.command.marker)
        except AlignmentError as error:
            raise CallError(f'the output cannot be read as the text with replaced spans on {which}: {error}') from None

    def _given(self, text: str, data: bytes, path: tuple[str, ...]) -> tuple[list[Interval], bool]:
        command = self.command
        which = 'the marker call' if command.marker_arguments else 'the plain call'
        first = self.call((*command.marker_arguments, *path), data, which)
        spans = self.spans(text, first, which)
        if not spans:
            return [], False
        again_input, again_arguments = first, command.marker_arguments
        if command.marker_arguments and command.plain_replacement is not None:
            plain = self.call(path, data, 'the plain call')
            if plain != render(text, spans, command.plain_replacement).encode('utf-8'):
                raise CallError(
                    'the output without the marker arguments differs from the text with the plain replacement at the spans'
                )
            again_input, again_arguments = plain, ()
        again = self.call((*again_arguments, *path), again_input, 'the second pass')
        return spans, again != again_input

    def outcome(self, text: str, path: str | None = None) -> Outcome:
        """Run the calls of one case: the first call, the cross-check, the second pass, the call without the path.

        A failed call, or an output without the marker arguments that is not the text with the plain
        replacement at the spans, raises the `CallError` that names it.

        Args:
            text: The case's text.
            path: The file path its rule test sets, or None.

        Returns:
            The replaced spans, whether a second pass changed the output, and, for a case given its path,
            the spans of the call without it.
        """
        command = self.command
        data = text.encode('utf-8')
        argument = command.path_argument
        extra = (argument.replace('{path}', path),) if argument is not None and path is not None else ()
        spans, changed = self._given(text, data, extra)
        if not extra:
            return Outcome(tuple(spans), second_pass_changed=changed)
        which = 'the call without the path'
        without = self.spans(text, self.call(command.marker_arguments, data, which), which)
        return Outcome(tuple(spans), second_pass_changed=changed, without_path=tuple(without))

    def outcome_or_error(self, case: tuple[str, str | None]) -> Outcome | str:
        """Run the calls of one case, turning a failure into its reason.

        Args:
            case: The case's text and the file path its rule test sets, or None.

        Returns:
            The outcome, or the reason the case failed.
        """
        try:
            return self.outcome(*case)
        except CallError as error:
            return str(error)


def private_key_block() -> str:
    """Take the private-key block of the first private-key case of the default generated set.

    Returns:
        The block.
    """
    case = next(case for case in generate() if case.category == 'private-key')
    start, end, _ = case.secrets[0]
    return case.text[start:end]


def run_controls(runner: Runner) -> None:
    """Run the two controls before the cases.

    Args:
        runner: The runner of the command.

    Raises:
        UsageError: When the text with no secret does not come back byte for byte, or the private-key
            block comes back with no replaced span; the message says what the command did.
    """
    arguments = runner.command.marker_arguments
    identity = IDENTITY_CONTROL.encode('utf-8')
    try:
        output = runner.call(arguments, identity, 'the identity control')
    except CallError as error:
        raise UsageError(f'the identity control failed: {error}') from None
    if output != identity:
        raise UsageError(
            'the identity control failed: a text with no secret, with Cyrillic letters and CRLF line ends, '
            'did not come back byte for byte'
        )
    block = private_key_block()
    try:
        which = 'the positive control'
        spans = runner.spans(block, runner.call(arguments, block.encode('utf-8'), which), which)
    except CallError as error:
        raise UsageError(f'the positive control failed on a private-key block: {error}') from None
    if not spans:
        raise UsageError('the positive control failed: a private-key block came back with no replaced span')


def command(arguments: argparse.Namespace) -> Command:
    """Build the command from the parsed arguments.

    Args:
        arguments: The arguments of `external`.

    Returns:
        The command.

    Raises:
        UsageError: When no command, no marker argument and no plain replacement, a marker argument
            without both halves of the marker, an empty plain replacement without marker arguments, a
            timeout of 0 or less, a worker count below 1, or a path argument that does not hold `{path}` once or comes
            without `--rule-tests` is given.
    """
    if not arguments.program:
        raise UsageError('name the command after --')
    markers = tuple(arguments.marker_arg)
    plain = arguments.plain_replacement
    if not markers and plain is None:
        raise UsageError('give --marker-arg, --plain-replacement or both')
    for marker in markers:
        if MARKER_OPEN not in marker or MARKER_CLOSE not in marker:
            raise UsageError(f'a marker argument holds both {MARKER_OPEN} and {MARKER_CLOSE}, not {marker!r}')
    if not markers and not plain:
        raise UsageError('a plain replacement read as the marker cannot be empty')
    if arguments.timeout <= 0 or arguments.workers < 1:
        raise UsageError('--timeout must be above 0 and --workers at least 1')
    path = arguments.path_arg
    if path is not None and path.count('{path}') != 1:
        raise UsageError(f'a path argument holds {{path}} once, not {path!r}')
    if path is not None and arguments.rule_tests is None:
        raise UsageError('--path-arg gives the file path of a rule test: it needs --rule-tests')
    ok = frozenset(arguments.ok_status or (0,))
    return Command(tuple(arguments.program), markers, plain, ok, arguments.timeout, path)


def refuse_marked(cases: Sequence[Case], command: Command) -> None:
    """Refuse a set whose texts hold what the alignment reads as a marker.

    Args:
        cases: The cases.
        command: The command.

    Raises:
        UsageError: When a case text holds a marker half or a non-empty plain replacement.
    """
    marks = [MARKER_OPEN, MARKER_CLOSE, *([command.plain_replacement] if command.plain_replacement else [])]
    for case in cases:
        for mark in marks:
            if mark in case.text:
                raise UsageError(f'the text of case {case.id} holds the marker text {mark!r}')


def _tool(arguments: argparse.Namespace) -> dict[str, str | None]:
    given = {field: getattr(arguments, attribute) for field, attribute in TOOL_ARGUMENTS.items()}
    return {'name': arguments.tool, 'version': arguments.tool_version, **given}


def recording(arguments: argparse.Namespace, chosen: case_sets.CaseSet) -> comparison.Recording | None:
    """Describe the run that `--record` or `--check-record` stores or checks.

    Args:
        arguments: The arguments of `external`.
        chosen: The set of cases.

    Returns:
        The recording, or None when neither option is given.

    Raises:
        UsageError: When either is given with `--cases`, or without `--library-commit`, or `--record`
            without every tool field.
    """
    if arguments.record is None and arguments.check_record is None:
        return None
    if arguments.cases is not None:
        raise UsageError('--record and --check-record store rows of a set of the benchmark, not of a labeled file')
    if arguments.library_commit is None:
        raise UsageError('--record and --check-record name the commit of the library: pass --library-commit')
    tool = _tool(arguments)
    if arguments.record is not None:
        absent = [f'--tool-{field.replace("_", "-")}' for field, value in tool.items() if value is None]
        if absent:
            raise UsageError(f'--record stores the facts of the tool: pass {", ".join(absent)}')
    commit, version = arguments.library_commit, arguments.library_version
    return case_sets.recording(chosen, library_commit=commit, library_version=version, tool=tool)


def _ran(arguments: argparse.Namespace, command: Command) -> dict[str, Any]:
    program, *given = command.arguments
    ran: dict[str, Any] = {
        'command': {
            'tool': arguments.tool,
            'version': arguments.tool_version,
            'arguments': [Path(program).name, *given],
            'marker_arguments': list(command.marker_arguments),
            'plain_replacement': command.plain_replacement,
        }
    }
    if command.path_argument is not None:
        ran['command']['path_argument'] = command.path_argument
    if arguments.union_with is not None:
        ran['configuration'] = arguments.union_with
    return ran


def _united(arguments: argparse.Namespace, cases: Sequence[Case]) -> list[tuple[tuple[Interval, ...], frozenset[str]]]:
    if arguments.union_with is None:
        return [((), frozenset())] * len(cases)
    found: list[tuple[tuple[Interval, ...], frozenset[str]]] = []
    with configs.open_redactor(arguments.union_with, arguments.model_dir) as redactor:
        for case in cases:
            prediction, stages = run.predict(redactor, case.text)
            found.append((prediction.spans, stages))
    return found


def _check_union(arguments: argparse.Namespace) -> None:
    name = arguments.union_with
    if name is None:
        return
    if name not in configs.CONFIGURATIONS:
        raise UsageError(f'unknown configuration {name!r}; known: {", ".join(configs.CONFIGURATIONS)}')
    if configs.CONFIGURATIONS[name].needs_model and arguments.model_dir is None:
        raise UsageError(f'the {name} configuration runs a model: pass --model-dir')


def main(arguments: argparse.Namespace, results_dir: Path, out: TextIO) -> int:
    """Run `external`: the controls, the command over the cases, the scoring and the stored row.

    Args:
        arguments: The parsed arguments of `external`.
        results_dir: The directory holding `comparison.json`.
        out: Where the tables, the errors and the differences go.

    Returns:
        0 on success, 1 when a call failed, `--check-record` found a difference, or a `--record` completed
        the rows the page reads and the page refuses them (`comparison_render.publish`). A usage error or a
        failed control reaches the caller as the `UsageError` it raises, before any case is run and with
        nothing stored.
    """
    runner = Runner(command(arguments))
    _check_union(arguments)
    chosen = case_sets.case_set(arguments, results_dir, tool_commit=arguments.tool_commit, out=out)
    cases = chosen.cases
    paths = chosen.tests.paths if chosen.tests is not None else (None,) * len(cases)
    record = recording(arguments, chosen)
    refuse_marked(cases, runner.command)
    if record is not None:
        comparison_store.prepare(results_dir, record, storing=arguments.record is not None)
    run_controls(runner)
    started = time.perf_counter()
    with ThreadPoolExecutor(arguments.workers) as pool:
        work = [(case.text, path) for case, path in zip(cases, paths, strict=True)]
        outcomes = list(pool.map(runner.outcome_or_error, work))
    errors = [(case.id, outcome) for case, outcome in zip(cases, outcomes, strict=True) if isinstance(outcome, str)]
    done = [outcome for outcome in outcomes if isinstance(outcome, Outcome)]
    if errors:
        print(f'{runner.calls} calls of the command', file=out)
        noun = 'error' if len(errors) == 1 else 'errors'
        print(f'{len(errors)} {noun}; no table is printed and nothing is stored:', file=out)
        for identifier, reason in errors:
            print(f'{identifier}: {reason}', file=out)
        return 1
    united = _united(arguments, cases)
    predictions: list[Prediction] = []
    without_path: list[str] = []
    flagged: dict[tuple[str, str], Counter[str]] = {}
    for case, outcome, (extra, stages) in zip(cases, done, united, strict=True):
        predictions.append(Prediction(outcome.spans + extra, second_pass_changed=outcome.second_pass_changed))
        if outcome.without_path is not None:
            without_path.append(comparison.letter(case, Prediction(outcome.without_path + extra)))
        names = stages | ({arguments.tool} if outcome.spans else set())
        if not case.secrets and names:
            flagged.setdefault((case.category, case.language), Counter()).update(names)
    by_stage = {group: dict(sorted(counter.items())) for group, counter in flagged.items()}
    seconds = time.perf_counter() - started
    behind = tuple(stages for _, stages in united)
    measurement = run.Measurement(score(cases, predictions), by_stage, seconds, tuple(predictions), behind)
    measured = arguments.tool if arguments.union_with is None else f'{arguments.tool}+{arguments.union_with}'
    name = arguments.record or arguments.check_record or measured
    measured_document = run.document({name: measurement}, seed=chosen.seed, size=len(cases))
    if arguments.union_with is not None:
        configurations = measured_document['configurations']
        configurations[name] = run.without_second_pass(configurations[name])
    source = case_sets.source_line(chosen, results_table=False)
    print(run.render_measured(measured_document, source, case_sets.cases_line(chosen)), file=out)
    print(f'{runner.calls} calls of the command', file=out)
    if record is None:
        return 0
    second_pass = None if arguments.union_with is not None else measurement.score.total().second_pass_changes
    letters = ''.join(without_path) if runner.command.path_argument is not None else None
    rows = {name: comparison.row(record, _ran(arguments, runner.command), measurement, second_pass, without_path=letters)}
    if arguments.record is not None:
        return comparison_render.publish(results_dir, comparison_store.save(results_dir, record, rows, out), out)
    return comparison_store.check(results_dir, record, rows, out)
