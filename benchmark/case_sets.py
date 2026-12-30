"""The set of cases a run of `run` or `external` measures, and what a run that stores or checks rows records.

`case_set` builds the cases the options name: the generated cases, their like-for-like variant
(`benchmark.variant`), the other tool's rule tests (`benchmark.rule_tests`) or a labeled file.
`recording` describes a run of `--record` or `--check-record` on one of them, and `source_line` and
`cases_line` name the set in the tables a run prints.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import TextIO

import secret_redactor
from benchmark import rule_tests
from benchmark import run
from benchmark import variant
from benchmark.comparison import Recording
from benchmark.comparison_store import FILE_NAME
from benchmark.comparison_store import read
from benchmark.configs import UsageError
from benchmark.generate import Case
from benchmark.generate import generate

_METRICS = 'The metrics are defined in `docs/benchmark.md`.'


@dataclass(frozen=True, slots=True)
class CaseSet:
    """The cases a run measures, and what `comparison.json` stores of them.

    Attributes:
        name: The name of the set, or None for a labeled file.
        cases: The cases.
        seed: The seed of generated cases and of the variant made from them, or None.
        entry: What the set's entry in `sets` holds, or None for a labeled file.
        tests: The rule tests behind the cases of the set `rule-tests`, or None for any other set.
    """

    name: str | None
    cases: tuple[Case, ...]
    seed: int | None
    entry: dict[str, Any] | None
    tests: rule_tests.RuleTests | None


def _tool_commit(results_dir: Path) -> str:
    stored = read(results_dir)
    if stored is None or stored['tool'] is None:
        raise UsageError(
            f'the rule tests are held to the commit of the tool, and {FILE_NAME} holds no tool yet: '
            'record a row of the tool first'
        )
    commit: str = stored['tool']['commit']
    return commit


def case_set(arguments: argparse.Namespace, results_dir: Path, *, tool_commit: str | None, out: TextIO) -> CaseSet:
    """Build the cases the arguments name.

    With `--record` or `--check-record`, the rule tests must come from the tool's commit: the one given,
    or else the one `comparison.json` holds; without them any dump is read, and its revision is printed.

    Args:
        arguments: The arguments of `run` or `external`.
        results_dir: The directory holding `comparison.json`.
        tool_commit: The tool commit the command was given, or None.
        out: Where the revision of a dump read without storing is printed.

    Returns:
        The set.

    Raises:
        UsageError: When more than one set is named, the dump is refused or names another revision than
            the tool's commit, or the variant fails one of its checks.
    """
    named = [arguments.variant, arguments.rule_tests, arguments.cases]
    if sum(option is not None for option in named) > 1:
        raise UsageError('name one set of cases: --variant, --rule-tests or --cases')
    if arguments.rule_tests is not None:
        storing = bool(arguments.record or arguments.check_record)
        revision = (tool_commit or _tool_commit(results_dir)) if storing else None
        try:
            tests = rule_tests.load(arguments.rule_tests, revision)
        except rule_tests.DumpError as error:
            raise UsageError(str(error)) from None
        if not storing:
            print(f'rule tests of revision {tests.revision}', file=out)
        lines = [
            {'kind': case.category, 'rule': rule, 'path': path is not None}
            for case, rule, path in zip(tests.cases, tests.rules, tests.paths, strict=True)
        ]
        entry = {
            'commit': tests.revision,
            'rules': tests.rule_count,
            'totals': tests.totals,
            'left_out': tests.left_out,
            'lines': lines,
        }
        return CaseSet(rule_tests.NAME, tests.cases, None, entry, tests)
    if arguments.cases is not None:
        return CaseSet(None, tuple(run.load_cases(arguments.cases)), None, None, None)
    cases = generate(arguments.seed, arguments.size)
    if arguments.variant is not None:
        try:
            made = variant.like_for_like(cases)
        except variant.VariantError as error:
            raise UsageError(str(error)) from None
        return CaseSet(variant.NAME, made.cases, arguments.seed, dict(made.counts), None)
    entry = {'cases': [f'{case.category}/{case.language}' for case in cases]}
    return CaseSet('generated', tuple(cases), arguments.seed, entry, None)


def source_line(chosen: CaseSet, *, results_table: bool) -> str:
    """Give the source line of the tables a run prints, which names what can store their counts.

    Args:
        chosen: The set the run measured.
        results_table: Whether the command stores the counts of the generated cases in `results.json`
            too, as `run --write` does.

    Returns:
        The line: `--write` and `--record` for the generated cases of `run`, `--record` for any other
        set of the benchmark, and neither for a labeled file.
    """
    if chosen.name is None:
        labeled = 'on a labeled file, which neither `--write` nor `--record` stores'
        return f'The counts below were measured by this run {labeled}. {_METRICS}'
    stores = 'only `--record` stores them in `comparison.json`'
    if results_table and chosen.name == 'generated':
        stores = 'only `--write` stores them in `results.json`, and only `--record` in `comparison.json`'
    return f'The counts below were measured by this run; {stores}. {_METRICS}'


def cases_line(chosen: CaseSet) -> str | None:
    """Name the cases of a set in the tables a run prints.

    Args:
        chosen: The set the run measured.

    Returns:
        The line for the like-for-like cases and the rule tests, or None for the generated cases and a
        labeled file, which the tables name by their seed or as a labeled file.
    """
    count = run.case_count(len(chosen.cases))
    if chosen.name == variant.NAME:
        hosts = 'with reserved `.test` hosts and `eyJ` JWT values'
        return f'- Like-for-like cases: the generated cases of seed {chosen.seed}, {count}, {hosts}'
    if chosen.tests is not None:
        return f'- Rule tests of revision {chosen.tests.revision}: {count}'
    return None


def recording(
    chosen: CaseSet, *, library_commit: str, library_version: str | None, tool: dict[str, str | None] | None
) -> Recording:
    """Describe a run that stores or checks rows of a set.

    Args:
        chosen: The set, which is not a labeled file.
        library_commit: The commit of the library, as given with `--library-commit`.
        library_version: The version of the library given with `--library-version`, or None to take the
            installed package's.
        tool: The tool fields given, or None for library configurations.

    Returns:
        The recording; a run on the rule tests is held to the caught fraction, the platform and the Python
        version only.

    Raises:
        UsageError: When the set is a labeled file.
    """
    if chosen.name is None or chosen.entry is None:
        raise UsageError('--record and --check-record store rows of a set of the benchmark, not of a labeled file')
    measured = run.document({}, seed=chosen.seed, size=len(chosen.cases))
    held = [field for field in run.SETTINGS if chosen.tests is None or field not in ('seed', 'size')]
    settings = {field: measured[field] for field in held}
    version = secret_redactor.__version__ if library_version is None else library_version
    library = {'version': version, 'commit': library_commit}
    return Recording(settings, library, tool, chosen.name, chosen.entry, chosen.cases, chosen.tests)
