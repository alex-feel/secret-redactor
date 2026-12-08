"""Write the table of built-in token shapes into `docs/rules.md`, or check that the page holds it.

Usage: `python tools/token_shapes_table.py [--check] [--page PATH]`. The table lists every shape of
`builtin_token_shapes()` with its kind and the literal prefixes a match can begin with. It stands
between the two marker comments `<!-- token-shapes:start -->` and `<!-- token-shapes:end -->` of the
page. Without `--check` the tool rewrites that part of the page; with `--check` it changes nothing and
exits with 1 when the page does not hold the current table, so a test keeps the page in step with the
data.
"""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from secret_redactor.stages import builtin_token_shapes

START = '<!-- token-shapes:start -->'
END = '<!-- token-shapes:end -->'
PAGE = Path(__file__).resolve().parents[1] / 'docs' / 'rules.md'


def render_table() -> str:
    """Render the table of built-in token shapes as Markdown.

    Returns:
        The table, one row per shape in table order, ending with a line break.
    """
    rows = ['| Shape | Kind | A match begins with |', '| --- | --- | --- |']
    for shape in builtin_token_shapes():
        begins = ', '.join(f'`{prefix}`' for prefix in shape.prefixes) or 'no fixed text (structural shape)'
        rows.append(f'| `{shape.id}` | {shape.kind} | {begins} |')
    return '\n'.join(rows) + '\n'


def with_table(page: str) -> str:
    """Return a page with its table part replaced by the current table.

    Args:
        page: The text of the page, holding both marker comments in order.

    Returns:
        The page with the current table between the markers.

    Raises:
        ValueError: When the page does not hold both markers in order.
    """
    start = page.find(START)
    end = page.find(END)
    if start < 0 or end < start:
        raise ValueError(f'the page must hold {START} and then {END}')
    return f'{page[: start + len(START)]}\n\n{render_table()}\n{page[end:]}'


def main(arguments: Sequence[str]) -> int:
    """Rewrite or check the table in the page.

    Args:
        arguments: The command-line arguments.

    Returns:
        1 when `--check` finds the page out of date, else 0.
    """
    parser = argparse.ArgumentParser(description='Write or check the token-shape table of docs/rules.md.')
    parser.add_argument('--check', action='store_true', help='change nothing; fail when the page is out of date')
    parser.add_argument('--page', type=Path, default=PAGE, help='the page to write or check')
    options = parser.parse_args(arguments)
    page = options.page.read_text(encoding='utf-8')
    current = with_table(page)
    if options.check:
        if current != page:
            print(f'{options.page} does not hold the current token-shape table; run python tools/token_shapes_table.py')
            return 1
        return 0
    options.page.write_text(current, encoding='utf-8', newline='\n')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
