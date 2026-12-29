"""The comparison data: rows of another redactor and of the library's own configurations, kept in one file.

`comparison.json`, next to this module, holds every row a comparison page reads. `python -m benchmark
external --record ROW` stores the row of a command, and `python -m benchmark run --record` stores each
named configuration as the row `<config>@<set>`; `--check-record` measures the same rows again and lists
every difference from the stored ones. The file holds six blocks:

- `settings`: seed, size, caught fraction, platform and Python, in the form `results.json` holds them.
- `library`: the version given with `--library-version`, or else that of the installed package, and the
  commit given with `--library-commit`.
- `date`: the UTC date of the latest `--record`, as `YYYY-MM-DD`; `--check-record` does not compare it.
- `tool`: the other tool's name, version, source repository, tag, commit, license, how it was installed and
  the SHA-256 of its binary; null until a row of a command is recorded.
- `sets`: per set of cases, what a page needs to know of it without generating it: for `generated`, the
  category and language of each case in case order, written `category/language`; for `like-for-like`,
  the counts of what the variant changed (`benchmark.variant`), its cases sharing the categories and
  languages of the generated ones; for `rule-tests`, the commit of the other tool's source, the number of
  rules its default configuration registers, the tests of each kind, the tests left out, and per line
  its kind, its rule id and whether its test sets a file path (`benchmark.rule_tests`).
- `rows`: per row id, the set, what ran (a command with its arguments, the program named by its file name
  alone so that a check with the program at another path compares equal, its marker arguments and its
  path argument apart, or a configuration, or both for a union), the groups in the form of `results.json`,
  one outcome letter per case in the order of the set, and the second-pass changes, or null where they
  are undefined, as for a union, whose groups then hold no second-pass count either. A row of a command
  measured with `--path-arg` also holds `without_path`, one outcome letter per line whose test sets a
  path, from the call that gave that line no path. A row on the rule tests also holds, per line, the
  class of a replaced `no-match` line by what is replaced there, the class of an uncovered `match` line
  by where its expected secret stands, and the library's stage names behind its findings.

The outcome letters are `f` fully masked, `c` caught, `p` partial and `m` missed for a case holding a
secret, and `x` replaced in and `-` left clean for a case holding none. No case text, no path and no span
offset is stored. A `--record` replaces the row it names and keeps the others, and it refuses a run whose
settings, library, tool or set differ from the stored ones, so rows measured under two settings never
share a file; a run on the rule tests is held to the caught fraction, the platform and the Python version.

`Facts` reads what the comparison page (`benchmark.comparison_page`) shows from a complete document.

The classes are a reading of a value's shape by stated rules, not a judgment of each line. A replaced
value gets one class code (`classify_value`), a line the code of its value that reads most like a secret
(`ORDER`), or `expected secret of another rule` when a replaced value is the expected secret of another
rule's test (`classify_line`); the page sums the codes into seven classes (`PAGE_CLASSES`). An uncovered
`match` line gets the first context class that holds (`classify_context`).
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import re
from collections import Counter
from collections.abc import Collection
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import fields
from pathlib import Path
from typing import Any
from typing import TextIO

import secret_redactor
from benchmark import rule_tests
from benchmark import run
from benchmark import variant
from benchmark.configs import UsageError
from benchmark.generate import DEFAULT_SEED
from benchmark.generate import DEFAULT_SIZE
from benchmark.generate import Case
from benchmark.generate import generate
from benchmark.score import Counts
from benchmark.score import Prediction
from benchmark.score import score_case
from secret_redactor._intervals import Interval

FILE_NAME = 'comparison.json'
"""The data file, in the results directory."""

BLOCKS = ('settings', 'library', 'date', 'tool', 'sets', 'rows')
"""The blocks of the data file, in their order."""

TOOL_FIELDS = ('name', 'version', 'source', 'tag', 'commit', 'license', 'install', 'binary_digest')
"""The fields of the tool block."""

TOOL = 'betterleaks'
"""The row of the other tool's command on the generated cases."""

UNION = 'betterleaks+model'
"""The row that unites the other tool's spans with those of the library's model stage."""

RULES = 'rules@generated'
"""The row of the library's rule stages on the generated cases."""

MODEL = 'model@generated'
"""The row of the library's model stage on the generated cases."""

DEFAULT = 'default@generated'
"""The row of the library's default pipeline on the generated cases."""

TOOL_LIKE = 'betterleaks@like-for-like'
"""The row of the other tool's command on the like-for-like cases."""

RULES_LIKE = 'rules@like-for-like'
"""The row of the library's rule stages on the like-for-like cases."""

MODEL_LIKE = 'model@like-for-like'
"""The row of the library's model stage on the like-for-like cases."""

DEFAULT_LIKE = 'default@like-for-like'
"""The row of the library's default pipeline on the like-for-like cases."""

TOOL_RULE_TESTS = 'betterleaks@rule-tests'
"""The row of the other tool's command on its own rule tests."""

RULES_RULE_TESTS = 'rules@rule-tests'
"""The row of the library's rule stages on the other tool's rule tests."""

DEFAULT_RULE_TESTS = 'default@rule-tests'
"""The row of the library's default pipeline on the other tool's rule tests."""

PAGE_ROWS = (
    TOOL,
    UNION,
    RULES,
    MODEL,
    DEFAULT,
    TOOL_LIKE,
    RULES_LIKE,
    MODEL_LIKE,
    DEFAULT_LIKE,
    TOOL_RULE_TESTS,
    RULES_RULE_TESTS,
    DEFAULT_RULE_TESTS,
)
"""The rows the comparison page reads, in the order the data file keeps them."""

CAUGHT = 'fc'
"""The outcome letters of a case or line whose every secret is covered to the caught fraction."""

_METRICS = 'The metrics are defined in `docs/benchmark.md`.'

type Document = dict[str, Any]
"""A comparison document, as `comparison.json` holds it."""

type Row = dict[str, Any]
"""One stored row."""

RUN = 'repetitive or low-entropy value: run'
"""The narrower code of a repetitive value whose letters and digits hold a run of 8 or more of one character."""

REPETITIVE = 'repetitive or low-entropy value'
"""The code of a value of one character repeated, few distinct characters or low entropy."""

PATH = 'path or URL: path'
"""The narrower code of a path or URL that does not start with `http://` or `https://`."""

URL = 'path or URL'
"""The code of a web address, and of a path or URL the narrower code does not take."""

OTHER_SECRET = 'expected secret of another rule'
"""The code of a line whose replaced value another rule's test expects as its secret."""

ORDER = (
    'random-looking value',
    'other value',
    'short value',
    'code expression',
    RUN,
    REPETITIVE,
    'placeholder word',
    'reference to a variable or template',
    PATH,
    URL,
    'hex digest or id',
    'UUID',
    'word or identifier',
    'blank',
)
"""The value codes, the one that reads most like a secret first: a line takes the first of its values' codes."""

_RANDOM_CLASS = (
    'Random-looking value: 12 or more characters with letters and digits and an entropy of at least 3.3 bits per character'
)
_SHORT_CLASS = 'Short value (under 12 characters), or a longer one that lacks letters or digits or stays below that entropy'
_DUMMY_CLASS = 'Dummy value: one character repeated, few distinct characters or low entropy, often after a provider prefix'

PAGE_CLASSES = {
    _RANDOM_CLASS: ('random-looking value',),
    "Value another rule's test expects as its secret": (OTHER_SECRET,),
    _SHORT_CLASS: ('short value', 'other value'),
    _DUMMY_CLASS: (RUN, REPETITIVE),
    'Placeholder word, variable reference or template (`$VAR`, `${...}`, `{{...}}`)': (
        'placeholder word',
        'reference to a variable or template',
    ),
    'Code, identifier, path or URL': ('code expression', 'word or identifier', PATH, URL),
    'Hex run of 16 or more characters, or UUID': ('hex digest or id', 'UUID'),
}
"""The seven classes of the page, each with the codes it sums."""

_PLACEHOLDER_WORDS = re.compile(
    r'(?i)(x{3,}|\*{3,}|your|example|placeholder|changeme|change_me|redacted|dummy|sample|fake|mock|'
    r'insert|replace|todo|test|foo|bar|secret|password|passwd|token|apikey|api_key|key_here|here|value|'
    r'undefined|null|none|true|false|empty|abc|demo)'
)
_REFERENCE = re.compile(
    r'(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|process\.env|os\.environ|getenv|\{\{|\}\}|ENV\[|env\()'
)
_HEX = re.compile(r'^[0-9a-fA-F]+$')
_UUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_WORDISH = re.compile(r'^[A-Za-z]+([_.\-][A-Za-z]+)*$')
_CODEISH = re.compile(r'[()\[\];]|=>|->|::|\bnew\b|\breturn\b|\bfunc\b|\bdef\b|\bconst\b|\bvar\b|\blet\b')
_PREFIXED = re.compile(r'^[A-Za-z]{2,10}[_-]')
_URL_RULE = re.compile(r'(^|-)(url|uri|webhook)(-|$)')


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum(count / len(value) * math.log2(count / len(value)) for count in counts.values())


def classify_value(text: str) -> str:
    """Give a replaced value the code of its shape.

    Args:
        text: The replaced value.

    Returns:
        One of `ORDER`: the rules are tried in a fixed order, and the first that holds decides.
    """
    value = text.strip().strip('\'"`').strip()
    if not value:
        return 'blank'
    if _REFERENCE.search(value):
        return 'reference to a variable or template'
    web = value.startswith(('http://', 'https://'))
    if web or value.count('/') >= 2 or value.count('\\') >= 2:
        return URL if web else PATH
    core = re.sub(r'[^A-Za-z0-9]', '', value)
    longest_run = max((len(match.group(0)) for match in re.finditer(r'(.)\1*', core)), default=0)
    repetitive = RUN if longest_run >= 8 else REPETITIVE
    if len(core) >= 8 and (longest_run >= 8 or len(set(core.lower())) <= 4 or _entropy(core) < 2.5):
        return repetitive
    if _UUID.match(value):
        return 'UUID'
    if _HEX.match(value) and len(value) >= 16:
        return 'hex digest or id'
    if _CODEISH.search(value):
        return 'code expression'
    if len(value) >= 8 and len(set(value.lower())) / len(value) < 0.3:
        return repetitive
    if _WORDISH.match(value):
        return 'placeholder word' if _PLACEHOLDER_WORDS.search(value) else 'word or identifier'
    if _PLACEHOLDER_WORDS.search(value) and _entropy(value) < 3.6:
        return 'placeholder word'
    has_digit = any(character.isdigit() for character in value)
    has_alpha = any(character.isalpha() for character in value)
    if len(value) >= 12 and has_digit and has_alpha and _entropy(value) >= 3.3:
        return 'random-looking value'
    return 'short value' if len(value) < 12 else 'other value'


def classify_line(text: str, spans: Iterable[Interval], rule: str, owners: Mapping[str, Collection[str]]) -> str:
    """Give a line in which something is replaced the code of what is replaced there.

    Args:
        text: The line.
        spans: The replaced spans; at least one.
        rule: The id of the rule the line's test belongs to.
        owners: For each secret a test of the set expects, the rules whose tests expect it.

    Returns:
        `expected secret of another rule` when a replaced value is a secret only other rules' tests
        expect, and otherwise the code of the replaced value that comes first in `ORDER`.
    """
    codes: list[str] = []
    other = False
    for start, end in spans:
        value = text[start:end]
        codes.append(classify_value(value))
        rules = owners.get(value.strip().strip('\'"`'), ())
        other = other or bool(rules and rule not in rules)
    return OTHER_SECRET if other else min(codes, key=ORDER.index)


def classify_context(text: str, secret: str, rule: str, *, has_path: bool) -> str:
    """Give a line whose expected secret is left uncovered the class of where the secret stands.

    Args:
        text: The line.
        secret: Its longest expected secret.
        rule: The id of the rule the line's test belongs to.
        has_path: Whether the line's test sets a file path.

    Returns:
        The first class that holds, in this order: a credential URL, a curl command, a test with a path,
        a multi-line block, a `generic-` rule, a token with a fixed prefix, a short value, any other.
    """
    if '://' in secret or _URL_RULE.search(rule):
        return 'URL that carries the credential (webhook URL, URI)'
    if rule.startswith('curl-'):
        return 'credential in a curl command'
    if has_path:
        return 'line from a test that sets a file path'
    if '\n' in text:
        return 'value in a multi-line block (YAML, JSON, XML, config)'
    if rule.startswith('generic-'):
        return 'generic password or key after a naming word'
    if _PREFIXED.match(secret) and len(secret) >= 20:
        return 'provider token with a fixed prefix'
    if len(secret) < 16:
        return 'short provider value (under 16 characters)'
    return 'provider value with no fixed prefix'


def page_classes(codes: Iterable[str]) -> Counter[str]:
    """Sum line codes into the seven classes of the page.

    Args:
        codes: The code of each line.

    Returns:
        The lines of each class of `PAGE_CLASSES`, every class present and in its order.

    Raises:
        ValueError: When a code belongs to no class of the page.
    """
    class_of = {code: name for name, held in PAGE_CLASSES.items() for code in held}
    sums = Counter(dict.fromkeys(PAGE_CLASSES, 0))
    for code in codes:
        if code not in class_of:
            raise ValueError(f'the code {code!r} belongs to no class of the page')
        sums[class_of[code]] += 1
    return sums


def line_classes(tests: rule_tests.RuleTests, letters: str, predictions: Sequence[Prediction]) -> list[str | None]:
    """Classify the lines of a rule-test row that the page sorts into classes.

    Args:
        tests: The rule tests the row was measured on.
        letters: The row's outcome letter of each line.
        predictions: The row's prediction of each line.

    Returns:
        Per line, the code of a replaced `no-match` line, the context class of a `match` line whose
        expected secret no replaced span touches, and None for every other line.
    """
    owners: dict[str, set[str]] = {}
    for case, rule, expected in zip(tests.cases, tests.rules, tests.expected, strict=True):
        if not case.category.startswith('no-match'):
            for secret in expected:
                owners.setdefault(secret, set()).add(rule)
    classes: list[str | None] = []
    for index, (case, outcome, prediction) in enumerate(zip(tests.cases, letters, predictions, strict=True)):
        rule = tests.rules[index]
        if case.category == 'no-match' and outcome == 'x':
            classes.append(classify_line(case.text, prediction.spans, rule, owners))
        elif case.category == 'match' and outcome == 'm':
            secret = max(tests.expected[index], key=len)
            classes.append(classify_context(case.text, secret, rule, has_path=tests.paths[index] is not None))
        else:
            classes.append(None)
    return classes


class Facts:
    """What the comparison page reads from a complete comparison document.

    A row is named by its id, one of `PAGE_ROWS`, and a rule-test line or a generated case by its position
    in its set.

    Args:
        document: The document, holding every row of the page.
    """

    def __init__(self, document: Document) -> None:
        self.document = document
        self.rows: dict[str, Row] = {name: document['rows'][name] for name in PAGE_ROWS}
        self.class_names: tuple[str, ...] = tuple(PAGE_CLASSES)
        generated = [entry.split('/', 1) for entry in document['sets']['generated']['cases']]
        self.categories = [category for category, _ in generated]
        self.languages = [language for _, language in generated]
        lines = document['sets']['rule-tests']['lines']
        self.kinds: list[str] = [line['kind'] for line in lines]
        self.rule_ids: list[str] = [line['rule'] for line in lines]
        self.paths: list[bool] = [line['path'] for line in lines]

    def total(self, row: str) -> Counts:
        """Sum a row's stored groups.

        Args:
            row: The row id.

        Returns:
            The counts over every case of the row's set.
        """
        names = [field.name for field in fields(Counts)]
        groups = self.rows[row]['groups']
        return sum((Counts(**{name: group[name] for name in names if name in group}) for group in groups), Counts())

    def letters(self, row: str) -> str:
        """Give a row's outcome letters.

        Args:
            row: The row id.

        Returns:
            One letter per case or line of the row's set.
        """
        letters: str = self.rows[row]['letters']
        return letters

    def positive_categories(self) -> list[str]:
        """Name the categories of the generated set that hold a secret, in the order they first occur.

        Returns:
            The categories.
        """
        letters = next(row['letters'] for row in self.rows.values() if row['set'] == 'generated')
        return list(dict.fromkeys(c for c, letter in zip(self.categories, letters, strict=True) if letter not in 'x-'))

    def cases(self, category: str) -> list[int]:
        """Give the positions of a category's cases.

        Args:
            category: The category.

        Returns:
            The positions, in case order.
        """
        return [index for index, name in enumerate(self.categories) if name == category]

    def caught(self, row: str, category: str | None = None, language: str | None = None) -> int:
        """Count the cases a row on the generated or like-for-like set catches.

        Args:
            row: The row id.
            category: Only the cases of this category, when given.
            language: Only the cases of this language, when given.

        Returns:
            The cases.
        """
        return sum(
            letter in CAUGHT
            for letter, name, spoken in zip(self.letters(row), self.categories, self.languages, strict=True)
            if category in (None, name) and language in (None, spoken)
        )

    def lines(self, kind: str) -> list[int]:
        """Give the positions of the rule-test lines of a kind.

        Args:
            kind: The kind, such as `match` or `no-match`.

        Returns:
            The positions, in set order.
        """
        return [index for index, name in enumerate(self.kinds) if name == kind]

    def letters_of(self, row: str, kind: str) -> Counter[str]:
        """Count a rule-test row's outcome letters on the lines of a kind.

        Args:
            row: The row id.
            kind: The kind of line.

        Returns:
            The lines of each letter.
        """
        letters = self.letters(row)
        return Counter(letters[index] for index in self.lines(kind))

    def replaced(self, row: str, kind: str) -> int:
        """Count the lines of a kind in which a rule-test row replaces the expected secret, or anything.

        Args:
            row: The row id.
            kind: The kind of line.

        Returns:
            The `match` lines caught, or the `no-match` lines replaced in.
        """
        counts = self.letters_of(row, kind)
        return counts['x'] if kind.startswith('no-match') else counts['f'] + counts['c']

    def without_path(self, row: str) -> dict[int, str]:
        """Give a command's outcome letter without the path of each rule-test line whose test sets one.

        Args:
            row: The command's row on the rule tests.

        Returns:
            The letter of each such line, by its position.
        """
        positions = [index for index, path in enumerate(self.paths) if path]
        return dict(zip(positions, self.rows[row]['without_path'], strict=True))

    def path_lines(self) -> list[int]:
        """Give the `match` lines whose test sets a file path.

        Returns:
            Their positions.
        """
        return [index for index in self.lines('match') if self.paths[index]]

    def only(self, row: str, other: str) -> list[int]:
        """Give the `no-match` lines one rule-test row replaces something in and another leaves clean.

        Args:
            row: The row that replaces something.
            other: The row that leaves the lines clean.

        Returns:
            Their positions.
        """
        letters, others = self.letters(row), self.letters(other)
        return [index for index in self.lines('no-match') if letters[index] == 'x' and others[index] != 'x']

    def has(self, row: str, other: str, *codes: str) -> bool:
        """Tell whether a line only one rule-test row replaces something in has one of some class codes.

        Args:
            row: The row that replaces something, whose class codes are read.
            other: The row that leaves the lines clean.
            *codes: The codes.

        Returns:
            Whether such a line has one of them.
        """
        stored = self.rows[row]['classes']
        found = Counter(stored[index] for index in self.only(row, other))
        return any(found[code] for code in codes)

    def classes(self, row: str, positions: Iterable[int]) -> Counter[str]:
        """Sum the class codes a rule-test row stores for some lines into the seven classes of the page.

        Args:
            row: The row.
            positions: The lines.

        Returns:
            The lines of each class, every class present.
        """
        codes = self.rows[row]['classes']
        return page_classes(codes[index] for index in positions)


@dataclass(frozen=True, slots=True)
class Recording:
    """What a run that stores or checks rows measured them under.

    Attributes:
        settings: The settings block of the run.
        library: The library block: the version given, or else the installed one, and the commit given.
        tool: The tool fields the run was given, a field not given as None; None for a run of library
            configurations, which names no tool.
        set_name: The name of the set of cases.
        set_entry: What the set's entry in `sets` holds for these cases.
        cases: The cases, which name the case of a differing outcome letter.
        tests: The rule tests behind the cases of the set `rule-tests`, or None for any other set.
    """

    settings: dict[str, Any]
    library: dict[str, str]
    tool: dict[str, str | None] | None
    set_name: str
    set_entry: dict[str, Any]
    cases: tuple[Case, ...]
    tests: rule_tests.RuleTests | None = None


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


def add_set_options(command: argparse.ArgumentParser) -> None:
    """Add the options that choose the cases to a command of the benchmark.

    Args:
        command: The parser of `run` or `external`.
    """
    command.add_argument('--seed', type=int, default=DEFAULT_SEED, help='the seed the cases are generated from')
    command.add_argument('--size', type=int, default=DEFAULT_SIZE, help='the number of generated cases')
    command.add_argument('--cases', type=Path, help='score a labeled JSON Lines file instead of generated cases')
    variant_help = 'score the generated cases with reserved .test hosts and eyJ JWT values'
    command.add_argument('--variant', choices=(variant.NAME,), help=variant_help)
    command.add_argument('--rule-tests', type=Path, metavar='DUMP', help="score another tool's rule tests from its dump")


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


def row(
    recording: Recording,
    ran: Mapping[str, Any],
    measurement: run.Measurement,
    second_pass: int | None,
    *,
    without_path: str | None = None,
) -> Row:
    """Build the stored row of a measurement.

    Args:
        recording: The run the row was measured in.
        ran: What ran: a command, a configuration, or both.
        measurement: The measurement, holding the prediction and the stage names of each case.
        second_pass: The second-pass changes, or None where they are undefined.
        without_path: For a command measured with `--path-arg`, the outcome letter of each line whose
            test sets a path, from the call that gave it no path; None otherwise.

    Returns:
        The row; on the rule tests it also holds the class and the stage names of each line.
    """
    letters = ''.join(map(letter, recording.cases, measurement.predictions))
    groups = run.groups(measurement) if second_pass is not None else run.without_second_pass(run.groups(measurement))
    stored: Row = {'set': recording.set_name, 'ran': dict(ran), 'groups': groups, 'letters': letters}
    if without_path is not None:
        stored['without_path'] = without_path
    stored['second_pass'] = second_pass
    if recording.tests is not None:
        stored['classes'] = line_classes(recording.tests, letters, measurement.predictions)
        stored['stages'] = [sorted(stages) for stages in measurement.stages]
    return stored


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
        The stored document, from which `comparison_page.publish` writes the page.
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
