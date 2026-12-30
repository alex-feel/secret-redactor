"""Rendering and writing the comparison page, `comparison.md`, from `comparison.json` alone.

`render` fills the page text of `benchmark.comparison_page` with figures computed from the stored rows
and lays out its tables. It reads no other file and calls nothing of the library or of the generator:
the categories, languages and their order, the counts, the date, the versions and the commits all come
from the document, so a later change to the generator, a rule or `results.json` leaves the page of a
stored document as it was.

`render` raises `PageError` when a relation of `comparison_page.CLAIMS` does not hold, when a row the
page reads is missing, or when the other tool's row on the rule tests holds no outcome letters without
the path, so data that makes a sentence false never reaches the page under that sentence.

`publish` writes the page after a `--record` once every row of the page is stored, and `rerender`
writes it from the stored data alone, measuring nothing, for `python -m benchmark render-comparison`.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import TextIO

from benchmark import comparison
from benchmark import comparison_page
from benchmark import comparison_store
from benchmark.comparison import TOOL
from benchmark.comparison import TOOL_LIKE
from benchmark.comparison import TOOL_RULE_TESTS
from benchmark.comparison import UNION
from benchmark.configs import UsageError

PAGE_NAME = 'comparison.md'
"""The page, in the results directory beside `comparison.json`."""

ROW_LABELS = {
    TOOL: "the other tool's row on the generated cases",
    UNION: 'the union of the other tool and the model stage',
    TOOL_LIKE: "the other tool's row on the like-for-like cases",
    TOOL_RULE_TESTS: "the other tool's row on the rule tests",
}
"""How the messages of the page name the rows of the other tool; a row of the library goes by its id."""

_FIELD = re.compile(r'\{([a-z_]+(?:\.[a-z_]+)*)\}')
_TABLE = re.compile(r'\{table:([a-z_]+)\}')


class PageError(ValueError):
    """The page cannot be rendered from a document; the message says why."""


def missing(document: comparison.Document) -> list[str]:
    """Name the rows of the page that a document does not hold yet.

    Args:
        document: The comparison document.

    Returns:
        The missing rows, in page order, each by its label in `ROW_LABELS` or else by its id.
    """
    return [ROW_LABELS.get(name, name) for name in comparison.PAGE_ROWS if name not in document['rows']]


def render(document: comparison.Document) -> str:
    """Render the comparison page from a comparison document alone.

    Args:
        document: The document, as `comparison.json` holds it.

    Returns:
        The page as Markdown.

    Raises:
        PageError: When a row the page reads is missing, the other tool's row on the rule tests holds no
            `without_path` letters, or a relation of `comparison_page.CLAIMS` does not hold.
    """
    absent = missing(document)
    if absent:
        raise PageError(f'these rows are not stored: {"; ".join(absent)}')
    if 'without_path' not in document['rows'][TOOL_RULE_TESTS]:
        raise PageError(f'{ROW_LABELS[TOOL_RULE_TESTS]} holds no without_path letters: record it with --path-arg')
    facts = comparison.Facts(document)
    failed = [claim for claim in comparison_page.CLAIMS if not claim.holds(facts)]
    if failed:
        raise PageError('\n'.join(f'a relation a sentence of the page rests on does not hold: {c.relation}' for c in failed))
    values, tables = comparison_page.fields(facts), comparison_page.tables(facts)
    lines: list[str] = []
    for line in re.sub(r'\n +', ' ', comparison_page.PAGE).split('\n'):
        table = _TABLE.fullmatch(line)
        lines.extend(tables[table.group(1)] if table else [_FIELD.sub(lambda field: values[field.group(1)], line)])
    return '\n'.join(lines) + '\n'


def _write(results_dir: Path, document: comparison.Document, out: TextIO) -> int:
    try:
        page = render(document)
    except PageError as error:
        print(f'The page is not written: {error}', file=out)
        return 1
    (results_dir / PAGE_NAME).write_text(page, encoding='utf-8', newline='\n')
    print(f'wrote {PAGE_NAME} in {results_dir}', file=out)
    return 0


def publish(results_dir: Path, document: comparison.Document, out: TextIO) -> int:
    """Write the page of a document just stored by `--record`, once it holds every row the page reads.

    Args:
        results_dir: The directory holding `comparison.json` and the page.
        document: The stored document.
        out: Where the command reports what it wrote, or why it wrote no page.

    Returns:
        0 when the page is written or rows are still missing, 1 when the stored rows are complete and
        `render` refuses them; the page is then left as it is.
    """
    absent = missing(document)
    if absent:
        print(f'The page is not written until these rows are stored: {"; ".join(absent)}.', file=out)
        return 0
    return _write(results_dir, document, out)


def rerender(results_dir: Path, out: TextIO) -> int:
    """Write the page from `comparison.json` alone, measuring nothing, for `render-comparison`.

    Args:
        results_dir: The directory holding `comparison.json` and the page.
        out: Where the command reports what it wrote, or why it wrote no page.

    Returns:
        0 when the page is written, 1 when `render` refuses the stored data; the page is then left as it is.

    Raises:
        UsageError: When there is no `comparison.json`, or it is not a JSON object holding every block.
    """
    document = comparison_store.read(results_dir)
    if document is None:
        raise UsageError(f'there is no {comparison_store.FILE_NAME} in {results_dir} to render the page from')
    return _write(results_dir, document, out)
