"""The naming-word block of the rules page holds the built-in English file as it ships."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RULES_DOC = ROOT / 'docs' / 'rules.md'
ENGLISH_WORDS = ROOT / 'src' / 'secret_redactor' / 'data' / 'naming_words' / 'en.toml'
SECTION = '### Naming-word data'
TOML_FENCE = re.compile(r'^```toml\n(.*?)^```$', re.MULTILINE | re.DOTALL)


def page_block() -> str:
    """Return the first TOML block of the naming-word section of the rules page.

    Returns:
        The text of the block.
    """
    page = RULES_DOC.read_text(encoding='utf-8')
    start = page.index(SECTION)
    match = TOML_FENCE.search(page, start, page.index('\n## ', start))
    assert match is not None
    return match[1]


def test_the_naming_word_block_of_the_rules_page_equals_the_built_in_english_file() -> None:
    shipped = tomllib.loads(ENGLISH_WORDS.read_text(encoding='utf-8'))

    shown = tomllib.loads(page_block())

    assert set(shipped) == {
        'kinds',
        'pairs',
        'connectors',
        'labels',
        'identifiers',
        'records',
        'fields',
        'plain',
        'keys',
        'types',
        'commands',
        'digests',
    }
    assert shown == shipped
