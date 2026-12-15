"""Reader-facing texts name the product Secret Redactor, and the package name stays for what a reader types.

The package, the repository, the import and every command keep the name `secret-redactor`. A page or an
issue form may hold that name where it is something to type or to follow: in code, in an address and in
an attribute of markup. A sentence that names the product uses the display name, and so do the help of
each command and the logo, in its title and in the text a page gives in place of the image.
"""

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / 'README.md'
LOGO = ROOT / '.github' / 'images' / 'banner.svg'
LOGO_TITLE = '{http://www.w3.org/2000/svg}title'
IMAGE_TEXT = re.compile(r'<img\b[^>]*\balt="([^"]*)"')
"""The text a page gives in place of an image."""
DISPLAY_NAME = 'Secret Redactor'
PACKAGE_NAME = 'secret-redactor'

PAGES = sorted(
    [
        README,
        ROOT / 'SECURITY.md',
        ROOT / 'CONTRIBUTING.md',
        ROOT / 'THIRD_PARTY_NOTICES.md',
        ROOT / '.github' / 'PULL_REQUEST_TEMPLATE.md',
        *(ROOT / 'docs').glob('*.md'),
        *(ROOT / '.github' / 'ISSUE_TEMPLATE').glob('*.yml'),
    ]
)
"""The texts a reader meets: the pages, the pull request template and the issue forms.

The changelog is left out, because the release tool writes it from the subjects of the commits.
"""

FENCE = re.compile(r'\s*(```|~~~)')
TYPED_OR_FOLLOWED = (
    re.compile(r'`[^`\n]*`'),
    re.compile(r'https?://[^\s)>\]]+'),
    re.compile(r'\]\([^)\n]*\)'),
    re.compile(r'\b[a-z-]+="[^"\n]*"'),
)
"""Inline code, an address, the target of a link, and an attribute of markup."""


def prose(text: str) -> str:
    """Return a text without the parts a reader types or follows.

    Returns:
        The lines outside fenced code blocks, with each stretch of inline code, each address, each link
        target and each markup attribute replaced by a space.
    """
    kept: list[str] = []
    fenced = False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        bare = line
        for pattern in TYPED_OR_FOLLOWED:
            bare = pattern.sub(' ', bare)
        kept.append(bare)
    return '\n'.join(kept)


def test_prose_keeps_a_name_in_a_sentence_and_drops_a_name_to_type_or_follow() -> None:
    text = '\n'.join(
        [
            'secret-redactor in a sentence.',
            'Install `secret-redactor` first.',
            'See https://example.com/secret-redactor/ and [the page](https://example.com/secret-redactor).',
            '<span data-package="secret-redactor">the package</span>',
            '```text',
            'pip install secret-redactor',
            '```',
        ]
    )

    assert [line for line in prose(text).splitlines() if PACKAGE_NAME in line] == ['secret-redactor in a sentence.']


def test_the_pages_hold_the_readme_the_documentation_and_the_issue_forms() -> None:
    names = {page.relative_to(ROOT).as_posix() for page in PAGES}

    assert all(page.is_file() for page in PAGES)
    assert {'README.md', 'docs/models.md', '.github/ISSUE_TEMPLATE/bug-report.yml'} <= names


@pytest.mark.parametrize('page', PAGES, ids=[page.relative_to(ROOT).as_posix() for page in PAGES])
def test_a_page_holds_the_package_name_only_where_a_reader_types_or_follows_it(page: Path) -> None:
    sentences = [line.strip() for line in prose(page.read_text(encoding='utf-8')).splitlines() if PACKAGE_NAME in line]

    assert sentences == []


def test_the_logo_names_the_product_in_its_title_and_in_the_text_given_in_its_place() -> None:
    title = ET.fromstring(LOGO.read_bytes()).find(LOGO_TITLE)

    assert title is not None
    assert title.text == DISPLAY_NAME
    assert IMAGE_TEXT.findall(README.read_text(encoding='utf-8')) == [DISPLAY_NAME]


def test_the_readme_opens_by_naming_the_product() -> None:
    after_logo = README.read_text(encoding='utf-8').split('</h1>', 1)[1]

    assert after_logo.lstrip().startswith(f'{DISPLAY_NAME} removes secrets from text people wrote')


@pytest.mark.parametrize(
    ('module', 'description'),
    [
        ('secret_redactor', f'Tools for {DISPLAY_NAME}.'),
        ('benchmark', f'Run the {DISPLAY_NAME} benchmark.'),
    ],
)
def test_the_help_of_a_command_names_the_product(module: str, description: str) -> None:
    result = subprocess.run(
        [sys.executable, '-m', module, '--help'],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )

    assert result.returncode == 0, result.stderr
    assert description in result.stdout.splitlines()
