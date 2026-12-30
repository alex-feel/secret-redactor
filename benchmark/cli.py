"""The benchmark's command line: `python -m benchmark run`, `external` and `render-comparison`.

`python -m benchmark run --config NAME` generates the cases from `--seed` and `--size`, or reads a
labeled JSON Lines file named by `--cases`, runs each named configuration over them and prints the
time taken and the tables of the counts, under a heading that names the run as their source
(`benchmark.run`). `--write` stores the counts of the configurations run in `results.json` next to the
benchmark's modules, keeping the other configurations stored there, and renders `results.md` from that
file. `--check` compares the counts with `results.json` and exits with status 1 when any differs,
listing every difference. Both take only the configurations of the results table, `configs.CHECKED`, on
the generated cases.

`--variant like-for-like` runs the configurations on the generated cases with reserved hosts and `eyJ`
JWT values (`benchmark.variant`), and `--rule-tests DUMP` on another tool's own rule tests
(`benchmark.rule_tests`). `--record` stores each configuration run on one of these sets, the generated
cases included, as the row `<config>@<set>` of `comparison.json`, with the commit named by
`--library-commit` and the version named by `--library-version`, or else the installed package's, and
`--check-record` compares the rows with that file and exits with status 1 when any differs
(`benchmark.comparison`); neither reads or writes `results.json`. A row on the rule tests is recorded
only after a row of the tool, whose commit the dump must come from.

`python -m benchmark external` scores a command that redacts standard input on the same sets and stores
its row the same way (`benchmark.external`). The `--record` that stores the last row of the comparison
page also writes the page, `comparison.md`, and `python -m benchmark render-comparison` writes it again
from `comparison.json` alone, measuring nothing (`benchmark.comparison_render`).

Usage errors exit with status 2, and so does a configuration that cannot be built: an extra it needs
is not installed, its model directory does not hold the model's files, or the model there is one a
model stage cannot be built from, such as a model whose tokenizer is not a fast tokenizer. The time
taken is printed, never stored.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from benchmark import case_sets
from benchmark import comparison
from benchmark import comparison_render
from benchmark import comparison_store
from benchmark import configs
from benchmark import external
from benchmark import run
from benchmark import variant
from benchmark.configs import UsageError
from benchmark.generate import DEFAULT_SEED
from benchmark.generate import DEFAULT_SIZE
from secret_redactor import ConfigurationError
from secret_redactor import ModelFilesError

_LIBRARY_COMMIT = 'the commit of the library, for --record and --check-record'
_LIBRARY_VERSION = 'the version of the library, for --record and --check-record; the installed one when omitted'


def _set_options(command: argparse.ArgumentParser) -> None:
    command.add_argument('--seed', type=int, default=DEFAULT_SEED, help='the seed the cases are generated from')
    command.add_argument('--size', type=int, default=DEFAULT_SIZE, help='the number of generated cases')
    command.add_argument('--cases', type=Path, help='score a labeled JSON Lines file instead of generated cases')
    variant_help = 'score the generated cases with reserved .test hosts and eyJ JWT values'
    command.add_argument('--variant', choices=(variant.NAME,), help=variant_help)
    command.add_argument('--rule-tests', type=Path, metavar='DUMP', help="score another tool's rule tests from its dump")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='python -m benchmark', description='Run the Secret Redactor benchmark.')
    commands = parser.add_subparsers(dest='command', required=True)
    command = commands.add_parser('run', help='run configurations over the generated or given cases and score them')
    command.add_argument('--config', action='append', required=True, help=f'one of: {", ".join(configs.CONFIGURATIONS)}')
    command.add_argument('--model-dir', type=Path, help='the model directory of a configuration that runs a model')
    command.add_argument('--label', action='append', default=[], help='LABEL=KIND, for the transformers configuration')
    _set_options(command)
    command.add_argument('--library-commit', metavar='SHA', help=_LIBRARY_COMMIT)
    command.add_argument('--library-version', metavar='VERSION', help=_LIBRARY_VERSION)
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
    _set_options(command)
    path = 'one argument holding {path}, given with the file path of each rule test that sets one'
    command.add_argument('--path-arg', metavar='ARG', help=path)
    for field in external.TOOL_ARGUMENTS:
        name = field.replace('_', '-')
        command.add_argument(f'--tool-{name}', help=f'the {name.replace("-", " ")} of the program, for --record')
    command.add_argument('--library-commit', metavar='SHA', help=_LIBRARY_COMMIT)
    command.add_argument('--library-version', metavar='VERSION', help=_LIBRARY_VERSION)
    stored = command.add_mutually_exclusive_group()
    stored.add_argument('--record', metavar='ROW', help='store the row under this id in comparison.json')
    stored.add_argument('--check-record', metavar='ROW', help='exit with status 1 when the row differs from comparison.json')
    command.add_argument('program', nargs='*', metavar='COMMAND', help='after --: the command and its own arguments')


def _read(path: Path) -> run.Document | None:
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
    chosen = case_sets.case_set(arguments, results_dir, tool_commit=None, out=out)
    cases = chosen.cases
    record = None
    if rows:
        commit, version = arguments.library_commit, arguments.library_version
        record = case_sets.recording(chosen, library_commit=commit, library_version=version, tool=None)
        comparison_store.prepare(results_dir, record, storing=arguments.record)
    measurements: dict[str, run.Measurement] = {}
    for name in arguments.config:
        with configs.open_redactor(name, arguments.model_dir, labels) as redactor:
            measurements[name] = measurement = run.measure(redactor, cases)
        per_case = 1000 * measurement.seconds / max(len(cases), 1)
        timing = f'{run.case_count(len(cases))} in {measurement.seconds:.1f} s, {per_case:.1f} ms per case'
        print(f'{name}: {timing}', file=out)
    measured = run.document(measurements, seed=chosen.seed, size=len(cases))
    source = case_sets.source_line(chosen, results_table=True)
    print(run.render_measured(measured, source, case_sets.cases_line(chosen)), file=out)
    if record is not None:
        stored_rows = {
            f'{name}@{record.set_name}': comparison.row(
                record, {'configuration': name}, measurement, measurement.score.total().second_pass_changes
            )
            for name, measurement in measurements.items()
        }
        if arguments.record:
            return comparison_render.publish(results_dir, comparison_store.save(results_dir, record, stored_rows, out), out)
        return comparison_store.check(results_dir, record, stored_rows, out)
    if arguments.write:
        merged = run.merge(stored, measured)
        _write(results_dir / 'results.json', run.dump(merged))
        _write(results_dir / 'results.md', run.render(merged))
        print(f'wrote results.json and results.md in {results_dir}', file=out)
    if arguments.check and stored is not None:
        if (stored['platform'], stored['python']) != (measured['platform'], measured['python']):
            print(f'results.json was measured on {stored["platform"]}, {stored["python"]}', file=out)
        lines = run.differences(stored, measured, arguments.config)
        if lines:
            print('The counts differ from results.json:', *lines, sep='\n', file=out)
            return 1
        print('The counts match results.json.', file=out)
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    results_dir: Path = run.RESULTS_DIR,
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
        0 on success, 1 when `--check` or `--check-record` found a difference, a call of `external`
        failed, or the page refuses the stored rows, after a `--record` that completes them or in
        `render-comparison`, 2 on a usage error, a failed control of `external`, a missing extra, or a model
        directory or configuration a model stage cannot be built from.
    """
    arguments = _parser().parse_args(argv)
    try:
        if arguments.command == 'external':
            return external.main(arguments, results_dir, out or sys.stdout)
        if arguments.command == 'render-comparison':
            return comparison_render.rerender(results_dir, out or sys.stdout)
        return _run(arguments, results_dir, out or sys.stdout)
    except (UsageError, run.CasesError, ModelFilesError, ConfigurationError) as error:
        print(f'error: {error}', file=err or sys.stderr)
        return 2
