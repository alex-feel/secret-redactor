"""Tests of how the credential-position recognizers, the assignments and the widening components treat hostile text:
they finish in linear time on long repetitions, and their results keep their shape on any mix of fragments.
"""

from itertools import pairwise

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._intervals import Interval
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import attribute_names
from secret_redactor.stages._components import token_components
from secret_redactor.stages._positions import CredentialPosition
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages.position_reading import PLACEHOLDER
from tests.stages.position_reading import client_passwords
from tests.stages.position_reading import found

# Linear time on hostile inputs

MEGABYTE = 1 << 20


@pytest.mark.parametrize(
    'unit',
    [
        'a',
        'a=',
        'password=',
        'x://',
        'https://a:b@',
        '?token=a&',
        ';pwd=a',
        'curl -u a:b ',
        'curl -u a:b \\\n',
        '\\\n-u a:b ',
        '-u ',
        'Authorization: Bearer a ',
        'Authorization: Splunk a1b2c3d4 ',
        'k="a ',
        '[](',
        '@:',
        'n=s://h;',
        'n=s://a:b/;',
        'n=s://a:b/@;',
        'n=s://a:b@!/@h;',
        's://a:b@!/@h',
        's://a:b@!/@h,',
        's://a:b@!/@h;',
        'n=s://a:b/@,s://c:d/@h;',
        ',a:',
        's://a?,',
        's://a:b@h/?x=1,',
        's://a:b/@h#x;',
        's://h?n=s://a,',
        's://h?x=1,s://h&a=b,',
        's://a:b/@h?x=1;s://h&a=b,',
        'n=s://a/,s://b/;k=v;',
        ';a:/',
        'key="a" value="b" ',
        'key="a" ',
        'key="a"\n',
        'key="',
        'key="key="',
        'mysql -u a -pXy7kQ2 ',
        'mysql -u a ',
        'mysql ',
        'mysql \\\n',
        'mysql -p; ',
        'a mysql ',
        'kubectl exec x -- mysql -pXy7kQ2 ',
        '-- mysql ',
        'mysql -port=3307 ',
        'mysql -ppassword password ',
        'mysql -p\\"Ab9\\" ',
        'mysql -p\\" ',
        'mysql -p"} ',
        'mysql -p3306, ',
        'mysql -p"x", "y" ',
        "mysql -e 'a b;' -pX ",
        "mysql -e 'a ",
        'mysql -e "a \'b ',
        '"mysql", ',
        '"mysql","-uroot","-pXy7kQ2",',
        '"-x", "mysql", ',
        '\' , "mysql" ',
        '"mysql" ',
        '{"db":"mysql"},',
        '=mysql;',
        '{"DBInstanceIdentifier":"db-1","Engine":"mysql","Port":3306},',
        'sqlcmd -U a -P Xy7kQ2 ',
        'sqlcmd ',
        'sqlcmd \\\n',
        'sqlcmd -P ; ',
        'docker login -u ci -p Xy7kQ2 ',
        'helm registry login ',
        'sshpass -f f ssh -p 22 ',
        'sshpass -p X ssh -p 22 h ',
        'redis-cli --pass Xy7kQ2 ',
        'cqlsh -- ',
        '`sqlcmd` -P x ',
        'sqlcmd -Q "a -- b" -P x ',
        'sqlcmd "a -P x\n',
        'redis-cli -a \\"X\\" ',
        'sqlcmd -S [redacted secret 1] -U a -P Xy7kQ2 ',
        '[redacted secret 1] sqlcmd -P Xy7kQ2 ',
        PLACEHOLDER,
    ],
)
def test_every_recognizer_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    view = TextView(text)

    assert all(position.end <= len(text) for position in credential_positions(view))
    found_assignments = assignments(view)
    shaped = sum(view.is_value_shaped(*item.value, min_length=1, forms=builtin_written_forms()) for item in found_assignments)

    assert all(item.value[1] <= len(text) for item in found_assignments)
    assert all(end <= len(text) for _, end in attribute_names(view))
    assert shaped <= len(found_assignments)
    assert all(end <= len(text) for _, end in token_components(view))


def test_curl_followed_by_many_user_flags_finishes() -> None:
    text = 'curl ' + '-u a:b ' * (MEGABYTE // 7)

    assert len(found(text)) == MEGABYTE // 7


def test_a_client_followed_by_many_glued_flags_finishes() -> None:
    text = 'mysql ' + '-pX ' * (MEGABYTE // 4)

    assert len(client_passwords(text)) == MEGABYTE // 4


def option_passwords(text: str) -> list[CredentialPosition]:
    return [
        position for position in credential_positions(TextView(text)) if position.source is CredentialSource.OPTION_PASSWORD
    ]


@pytest.mark.parametrize(('client', 'unit'), [('sqlcmd ', '-P X '), ('sshpass ', '-p X '), ('docker login ', '-p X ')])
def test_a_client_followed_by_many_password_options_finishes(client: str, unit: str) -> None:
    text = client + unit * (MEGABYTE // len(unit))

    assert len(option_passwords(text)) == MEGABYTE // len(unit)


@pytest.mark.parametrize('unit', ['-Q "a -- b" ', '-S [redacted secret 1] -P X '])
def test_a_client_followed_by_many_options_it_reads_no_password_of_finishes(unit: str) -> None:
    text = 'sqlcmd ' + unit * (MEGABYTE // len(unit))

    assert option_passwords(text) == []


def test_a_quoted_client_followed_by_many_array_items_finishes() -> None:
    text = '["mysql"' + ', "-pX"' * (MEGABYTE // 7)

    assert len(client_passwords(text)) == MEGABYTE // 7


# Properties

FRAGMENTS = [
    'a',
    'Z9',
    ' ',
    '\n',
    '"',
    "'",
    '`',
    '=',
    ':',
    ': ',
    ';',
    ',',
    '&',
    '?',
    '#',
    '@',
    '/',
    '[',
    '](',
    ')',
    'https://',
    'bot1:',
    'password=',
    'token=',
    'curl ',
    '-u ',
    'Authorization: Bearer ',
    'X-Api-Key: ',
    PLACEHOLDER,
    '[redacted token 12]',
]
hostile_texts = st.lists(st.sampled_from(FRAGMENTS), max_size=40).map(''.join)


def covered(intervals: list[Interval] | tuple[Interval, ...]) -> set[int]:
    return {position for start, end in intervals for position in range(start, end)}


@given(hostile_texts)
def test_positions_and_assignments_are_non_empty_and_never_overlap_a_placeholder(text: str) -> None:
    view = TextView(text)
    in_placeholder = covered(view.placeholders)

    for position in credential_positions(view):
        assert 0 <= position.start < position.end <= len(text)
        assert not in_placeholder & set(range(position.start, position.end))
    for item in assignments(view):
        assert item.name[0] < item.name[1] <= item.value[0] < item.value[1] <= len(text)
        assert not in_placeholder & set(range(*item.name))
        assert not in_placeholder & set(range(*item.value))


@given(hostile_texts)
def test_credential_positions_are_sorted_and_distinct(text: str) -> None:
    positions = credential_positions(TextView(text))

    assert all(
        (left.start, left.end, left.source) < (right.start, right.end, right.source) for left, right in pairwise(positions)
    )


@given(hostile_texts)
def test_components_are_sorted_disjoint_and_inside_tokens(text: str) -> None:
    view = TextView(text)
    parts = token_components(view)

    assert all(start < end for start, end in parts)
    assert all(left_end <= right_start for (_, left_end), (right_start, _) in pairwise(parts))
    assert covered(parts) <= covered(view.tokens)
