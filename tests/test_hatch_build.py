"""The build hook names the release tag in every address of this repository on the default branch, and only there."""

import tomllib
from pathlib import Path
from typing import Any

import pytest

from hatch_build import REPOSITORY
from hatch_build import ReleaseTagLinks
from hatch_build import link_release_tag

ROOT = Path(__file__).resolve().parent.parent


def test_both_kinds_of_address_name_the_tag() -> None:
    text = (
        '<img src="https://raw.githubusercontent.com/alex-feel/secret-redactor/main/.github/images/banner.svg">\n'
        'See [Rules](https://github.com/alex-feel/secret-redactor/blob/main/docs/rules.md#token-shapes).\n'
    )

    assert link_release_tag(text, '1.2.3') == (
        '<img src="https://raw.githubusercontent.com/alex-feel/secret-redactor/v1.2.3/.github/images/banner.svg">\n'
        'See [Rules](https://github.com/alex-feel/secret-redactor/blob/v1.2.3/docs/rules.md#token-shapes).\n'
    )


@pytest.mark.parametrize(
    'address',
    [
        'https://github.com/someone/other/blob/main/README.md',
        'https://github.com/someone/secret-redactor/blob/main/README.md',
        'https://github.com/alex-feel/secret-redactor-plugins/blob/main/README.md',
        'https://raw.githubusercontent.com/someone/other/main/logo.svg',
        'https://raw.githubusercontent.com/alex-feel/secret-redactor-plugins/main/logo.svg',
        'https://example.com/alex-feel/secret-redactor/blob/main/README.md',
        'https://github.com/alex-feel/secret-redactor/tree/main/docs',
        'https://github.com/alex-feel/secret-redactor/blob/develop/README.md',
        'https://github.com/alex-feel/secret-redactor/issues',
    ],
)
def test_other_addresses_stay(address: str) -> None:
    text = f'Read [this]({address}) first.\n'

    assert link_release_tag(text, '1.2.3') == text


def test_the_word_main_outside_an_address_stays() -> None:
    text = 'The main branch holds main/ and /main/ and blob/main/ in prose.\n'

    assert link_release_tag(text, '1.2.3') == text


def test_only_the_branch_right_after_the_prefix_changes() -> None:
    text = (
        'https://github.com/alex-feel/secret-redactor/blob/main/docs/main/blob/main/x.md '
        'https://raw.githubusercontent.com/alex-feel/secret-redactor/main/main/x.svg'
    )

    assert link_release_tag(text, '2.0.0') == (
        'https://github.com/alex-feel/secret-redactor/blob/v2.0.0/docs/main/blob/main/x.md '
        'https://raw.githubusercontent.com/alex-feel/secret-redactor/v2.0.0/main/x.svg'
    )


@pytest.mark.parametrize('version', ['0.2.0rc1', '1.0.0.post1', '3.1.0a2', '1.0.0.dev4'])
def test_a_version_with_a_suffix_is_written_as_it_is(version: str) -> None:
    text = 'https://github.com/alex-feel/secret-redactor/blob/main/CHANGELOG.md'

    assert link_release_tag(text, version) == f'https://github.com/alex-feel/secret-redactor/blob/v{version}/CHANGELOG.md'


def test_every_address_changes_and_the_rest_of_the_text_stays() -> None:
    blob = 'https://github.com/alex-feel/secret-redactor/blob/main/'
    raw = 'https://raw.githubusercontent.com/alex-feel/secret-redactor/main/'
    text = f'a {blob}x b {raw}y c {blob}z d main\n'

    rewritten = link_release_tag(text, '0.1.0')

    assert blob not in rewritten
    assert raw not in rewritten
    assert rewritten.split('https://') == [
        'a ',
        'github.com/alex-feel/secret-redactor/blob/v0.1.0/x b ',
        'raw.githubusercontent.com/alex-feel/secret-redactor/v0.1.0/y c ',
        'github.com/alex-feel/secret-redactor/blob/v0.1.0/z d main\n',
    ]


def test_the_repository_is_the_one_the_project_names() -> None:
    project = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']

    assert project['urls']['Repository'] == f'https://github.com/{REPOSITORY}'
    assert 'readme' in project['dynamic']
    assert 'readme' not in project


def test_hook_sets_the_readme_as_markdown_with_line_feeds(tmp_path: Path) -> None:
    """A checkout made with line-ending conversion holds README.md with CRLF; the description keeps LF."""
    (tmp_path / 'README.md').write_bytes(
        b'# Title\r\n\r\n[Rules](https://github.com/alex-feel/secret-redactor/blob/main/docs/rules.md)\r\n'
    )
    project: dict[str, Any] = {'name': 'secret-redactor', 'version': '4.5.6', 'dynamic': ['readme']}

    ReleaseTagLinks(str(tmp_path), {}).update(project)

    assert project['readme'] == {
        'content-type': 'text/markdown',
        'text': '# Title\n\n[Rules](https://github.com/alex-feel/secret-redactor/blob/v4.5.6/docs/rules.md)\n',
    }
    assert project['version'] == '4.5.6'
    assert project['dynamic'] == ['readme']
