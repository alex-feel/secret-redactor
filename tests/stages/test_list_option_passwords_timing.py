"""The credential positions finish on a megabyte of each shape the reader of a password item in a list meets."""

import pytest

from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

MEGABYTE = 1 << 20
LIST_LINE = 'test: ["CMD", "redis-cli", "-h", "cache01", "-a", "Xy7kQ2", "ping"]\n'


def repeated(unit: str) -> str:
    return unit * (MEGABYTE // len(unit))


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (repeated(LIST_LINE), MEGABYTE // len(LIST_LINE)),
        ('[' + repeated('"redis-cli", ') + ']', 0),
        ('[' + repeated('"sqlcmd", "-P", ') + ']', 1),
        (repeated('[ '), 0),
        (repeated('- redis-cli\n'), 0),
        ('test: ["CMD", "mysql"' + repeated(', "-u"') + ', "-pXy7kQ2"]', 1),
    ],
    ids=['list lines', 'client items', 'client and option items', 'openers', 'block items', 'mysql array items'],
)
def test_the_positions_finish_on_a_megabyte_of_list_shapes(text: str, expected: int) -> None:
    positions = credential_positions(TextView(text))

    assert len(positions) == expected
    assert all(position.end <= len(text) for position in positions)
