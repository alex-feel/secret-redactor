"""Acceptance tests of a file named by a uuid, driven through the public API.

Upload and export services name a stored file by a uuid and its extension, as in `<uuid>.json`. Such a name comes
back as written, bare, as a piece of a route and inside prose written without blanks, while a value under a name or
after a word that names a secret is still replaced.
"""

import random
import uuid
from pathlib import Path

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.stages import unspaced as u

_UUIDS = random.Random(20261222)
_DRAWN = [str(uuid.UUID(int=_UUIDS.getrandbits(128))) for _ in range(13)]
U = _DRAWN[2]
"""A made-up uuid whose file names the entropy rule reports when it reads them as any other candidate."""
U2 = _DRAWN[12]
"""A second such uuid."""

UPLOADS = f'The upload returned {U}.json and the export {U2}.png.'


def redact(redactor: Redactor, text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


@pytest.mark.parametrize(
    'text',
    [UPLOADS, f'Saved to /var/uploads/{U}.json.', f'GET /api/v1/files/{U}.png HTTP/1.1', f'{u.FILE}{U}.png{u.UPLOADED}'],
)
def test_a_file_named_by_a_uuid_comes_back_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact_with_findings(text).findings == ()
    assert redact(Redactor(default_rules()), text) == text


def test_a_value_under_a_secret_name_or_after_a_naming_word_is_still_replaced() -> None:
    redactor = Redactor(default_rules())

    assigned = redactor.redact_with_findings(f'password={U}.png')
    assert assigned.text == 'password=[redacted password 1]'
    assert [finding.stages for finding in assigned.findings] == [('url-credentials', 'key-values', 'keywords')]

    named = redactor.redact_with_findings(f'the token {U}.png here')
    assert named.text == 'the token [redacted token 1] here'
    assert [finding.stages for finding in named.findings] == [('keywords',)]

    assert redact(redactor, f'password={U}.png then {U}.png again') == (
        'password=[redacted password 1] then [redacted password 1] again'
    )


@pytest.mark.parametrize('value', [f'uploads/{U}.json', f'{U}.tar.gz'])
def test_a_name_beyond_the_shape_is_still_replaced(value: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(f'Stored as {value} today.')
    assert redaction.text == 'Stored as [redacted secret 1] today.'
    assert [finding.stages for finding in redaction.findings] == [('entropy',)]


def test_the_stated_cost_a_value_of_the_shape_without_a_naming_word_is_left() -> None:
    redactor = Redactor(default_rules())

    assert redact(redactor, f'Use {U}.Done here') == f'Use {U}.Done here'
    named = redactor.redact_with_findings(f'Use the key {U}.Done here')
    assert named.text == 'Use the key [redacted secret 1] here'
    assert [finding.stages for finding in named.findings] == [('keywords',)]


@pytest.mark.model
def test_the_default_pipeline_leaves_files_named_by_a_uuid(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        assert redact(redactor, UPLOADS) == UPLOADS
