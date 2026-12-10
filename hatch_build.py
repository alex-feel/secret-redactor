"""Build hook that links the files of a release from the description of its distributions.

README.md links every file of this repository by its address on the default branch, because GitHub shows
the README of that branch. The package index shows the description of each release for as long as the
release exists, and the default branch can describe changes a release does not hold. So the description
inside every built distribution is README.md with each such address naming the tag of the release,
`v` followed by the project version, which the publish workflow requires the release tag to be.
"""

from pathlib import Path
from typing import Any

from hatchling.metadata.plugin.interface import MetadataHookInterface

REPOSITORY = 'alex-feel/secret-redactor'
"""The owner and name of this repository on GitHub, as `[project.urls]` names it."""
README = 'README.md'
_FILE_PAGE = f'https://github.com/{REPOSITORY}/blob/'
_RAW_FILE = f'https://raw.githubusercontent.com/{REPOSITORY}/'
_DEFAULT_BRANCH = 'main/'


def link_release_tag(text: str, version: str) -> str:
    """Make each address of this repository on the default branch name the tag of a release.

    Only the branch right after the repository changes, in the two forms the README uses: a file page
    `https://github.com/OWNER/NAME/blob/main/PATH` and a raw file `https://raw.githubusercontent.com/OWNER/NAME/main/PATH`.
    Addresses of other repositories, other pages of this one, and the word `main` anywhere else stay as they are.

    Args:
        text: The text to rewrite.
        version: The project version; the tag is `v` followed by it.

    Returns:
        The text with each such address naming the tag `v{version}` in place of the default branch.
    """
    tag = f'v{version}/'
    for prefix in (_FILE_PAGE, _RAW_FILE):
        text = text.replace(prefix + _DEFAULT_BRANCH, prefix + tag)
    return text


class ReleaseTagLinks(MetadataHookInterface):
    """Set the project description to README.md with its repository addresses naming the release tag."""

    def update(self, metadata: dict[str, Any]) -> None:
        """Set the `readme` field of the project table.

        README.md is read as text with newline translation, so the description has line feeds on every
        checkout, also one made with line-ending conversion switched on.

        Args:
            metadata: The project table of `pyproject.toml`, changed in place.
        """
        text = Path(self.root, README).read_text(encoding='utf-8')
        metadata['readme'] = {'content-type': 'text/markdown', 'text': link_release_tag(text, metadata['version'])}
