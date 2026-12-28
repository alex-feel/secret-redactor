"""Tests of a uuid joined to plain parts, which the entropy rule leaves as written.

A value that holds a uuid no ASCII letter or digit touches is cut at its uuids and at runs of `-`, `_`, `.`, `/`, `\\`,
`:`, `@` and `=`. When every other part is letters, letters followed by digits, or digits, and a part of eight letters
or more reads as words averaging four letters or more, the value is a path, a name or a suffix around a uuid and is
left. A path may open with `~/` or `~\\`. Uuids joined only to each other stay scored when a `:` or `@` stands among the
joins, as a credential pair writes them, or a `.` joins two of them, as an authorization code of uuids does. Every uuid is
drawn at run time so that the longest token of the line holding it scores above the entropy rule's floor.
"""

import pytest

from secret_redactor import ConfigurationError
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._entropy_shapes import uuid_joined
from secret_redactor.stages._value_shapes import shannon_entropy
from tests.stages import russian
from tests.stages.uuid_draws import draw
from tests.stages.uuid_draws import pair
from tests.stages.uuid_draws import scored
from tests.stages.uuid_draws import scores

LEFT = [
    'uploads/{U}.png',
    'uploads/{U}',
    './rec/{U}.png',
    'C:\\data\\rec\\{U}.png',
    'session-{U}',
    'session_{U}',
    'ws.{U}',
    'corp\\{U}',
    'apikey@{U}',
    'live_{U}',
    'session--{U}__x.log',
    'a/-/{U}.log',
    'qzxwvbn/{U}',
    'qzxwvbnmplkjhgfdsaq/{U}',
    'qZxWvBn/{U}',
    'AbcdEfghIjkl/{U}',
    'HTTPServerName/{U}',
    'QZXWVBNMP/{U}',
    'build42/{U}',
    russian.USERS + '/{U}.png',
    '{U}/{V}',
    '{U}:{V}:main',
    'uploads/{U}/page2.png',
    '/var/log/app/session-{U}.log',
    '/var/{U}.png',
    '/Users/dev/{U}.png',
    '~/cache/{U}.bin',
    '~\\cache\\{U}.bin',
    '~/{U}',
    '/oauth/callback?code=session-{U}&state=x',
]
"""Values left by the new clause, each written in `see <value> here`."""

SCORED = [
    'x{U}.png',
    '{U}9.png',
    'uploads/{U}x',
    'qZxWvBnM/{U}',
    'qZxWvBnMpLkJhGfDsAq/{U}',
    'AbcdEfghIjk/{U}',
    '9abc/{U}',
    'm4a/{U}',
    'a+b/{U}',
    'uploads/{U}.m4a',
    'uploads/{U}.png,x',
    '~user/{U}.bin',
    'a~/{U}.bin',
    '<uploads/{U}.png>',
    '{{uploads/{U}.png}}',
    '{U}:{V}',
    '{U}@{V}',
    '{U}.{V}',
]
"""Values the entropy rule reports over the whole value, as it did before the clause."""


def found(text: str, stage: Entropy | None = None) -> list[str]:
    spans = (stage or Entropy()).detect(text)
    return [text[span.start : span.end] for span in spans]


def line(value: str) -> tuple[str, str]:
    """Return a drawn line that holds the value in prose, and the value as drawn.

    Returns:
        The line and the value.
    """
    text, first, second = scored(f'see {value} here')
    return text, value.format(U=first, V=second)


@pytest.mark.parametrize('value', LEFT)
def test_a_uuid_joined_to_plain_parts_is_left(value: str) -> None:
    text, _ = line(value)
    assert found(text) == []


def test_two_uuids_joined_by_a_dash_are_left() -> None:
    """Two uuids joined only by a dash are left by the uuid clause, drawn so that they score at the rule's floor or above."""
    floor = Entropy().min_bits_per_char
    first, second = draw('U-V', lambda u, v: shannon_entropy(f'{u}-{v}') >= floor)
    assert found(f'see {first}-{second} here') == []


@pytest.mark.parametrize('template', ['path=uploads/{U}.png', 'md5sum=uploads/{U}.png'])
def test_an_assignment_whose_value_is_a_uuid_path_is_left_whole(template: str) -> None:
    text, _, _ = scored(template)
    assert found(text) == []


@pytest.mark.parametrize('value', SCORED)
def test_a_value_beyond_the_clause_is_reported_whole(value: str) -> None:
    text, drawn = line(value)
    assert found(text) == [drawn]


def test_a_code_value_of_uuids_joined_by_dots_is_reported_alone() -> None:
    """An authorization code written as three uuids joined by dots, as an identity provider writes one, is scored."""
    third, _ = pair('code of three uuids')
    text, first, second = scored(f'see /login/oauth2/code/oidc?state=x&code={{U}}.{{V}}.{third} here')
    assert found(text) == [f'{first}.{second}.{third}']


def test_a_code_value_with_a_part_that_is_no_name_is_reported_alone() -> None:
    text, first, _ = scored('see /oauth/callback?code=9abc-{U}&state=x here')
    assert found(text) == [f'9abc-{first}']


NO_WORD_TEST = (8, 0)
LENGTH_1 = (1, 4)
LENGTH_4 = (4, 4)
LENGTH_9 = (9, 4)
LENGTH_1_MEAN_1000 = (1, 1000)
"""Pairs of the long-part length and the least mean word length."""


@pytest.mark.parametrize(
    ('settings', 'value', 'left'),
    [
        (NO_WORD_TEST, 'qZxWvBnM/{U}', True),
        (NO_WORD_TEST, 'qZxWvBnMpLkJhGfDsAq/{U}', True),
        (NO_WORD_TEST, 'AbcdEfghIjk/{U}', True),
        (LENGTH_1, 'qZxWvBnM/{U}', False),
        (LENGTH_1, 'session-{U}', True),
        (LENGTH_1, 'AbcdEfghIjkl/{U}', True),
        (LENGTH_1, 'uploads/{U}.png', False),
        (LENGTH_1, 'uploads/{U}.json', True),
        (LENGTH_4, 'uploads/{U}.png', True),
        (LENGTH_9, 'qZxWvBnM/{U}', True),
        (LENGTH_9, 'qZxWvBnMpLkJhGfDsAq/{U}', False),
        (LENGTH_1_MEAN_1000, 'session-{U}', False),
        (LENGTH_1_MEAN_1000, 'build42/{U}', False),
        (LENGTH_1_MEAN_1000, '{U}/{V}', True),
    ],
)
def test_a_changed_setting_reaches_the_reading(settings: tuple[int, int], value: str, left: bool) -> None:
    text, drawn = line(value)
    length, mean = settings
    stage = Entropy(uuid_joined_long_part_length=length, uuid_joined_min_mean_word_length=mean)
    assert found(text, stage) == ([] if left else [drawn])


@pytest.mark.parametrize(
    ('template', 'finding'),
    [
        ('md5sum=qZxWvBnM/{U}', 'qZxWvBnM/{U}'),
        ('see /oauth/callback?code=qZxWvBnM-{U}&state=x here', 'qZxWvBnM-{U}'),
    ],
)
def test_a_changed_setting_reaches_an_assignment_value_and_a_code_value(template: str, finding: str) -> None:
    """The value of an assignment whose name is no plain part, and a query value under `code`, take the stage's bounds.

    The default reading reports the random part beside the uuid; with the word test off the value is left, both where
    the value is read on its own before the whole assignment and where a code value is read at its lower floor.
    """
    text, first, _ = scored(template)
    assert found(text) == [finding.format(U=first)]
    assert found(text, Entropy(uuid_joined_min_mean_word_length=0)) == []


def test_a_changed_setting_reaches_an_image_reference() -> None:
    """An image reference takes the stage's bounds before it is read part by part.

    With a long-part length of 1, the `com` of the registry host fails the word test, so the reference is read part by
    part and every part is plain, while the same reference with a tag that is no release name is scored whole. The uuid
    is drawn so that the path component that holds it scores above the floor on its own.
    """
    template = 'see registry.example.com/team/build-{U}:v1 here'
    first, _ = draw(template, lambda u, _: scores(f'build-{u}') and scores(template.format(U=u)))
    text = template.format(U=first)
    stage = Entropy(uuid_joined_long_part_length=1)
    assert found(text, stage) == []
    unreleased = f'registry.example.com/team/build-{first}:V1'
    assert found(f'see {unreleased} here', stage) == [unreleased]


def test_the_settings_have_the_approved_defaults() -> None:
    stage = Entropy()
    assert stage.uuid_joined_long_part_length == 8
    assert stage.uuid_joined_min_mean_word_length == 4


def test_a_stage_holds_the_settings_it_is_given() -> None:
    stage = Entropy(uuid_joined_long_part_length=12, uuid_joined_min_mean_word_length=5)
    assert stage.uuid_joined_long_part_length == 12
    assert stage.uuid_joined_min_mean_word_length == 5


def test_a_long_part_length_below_one_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='uuid_joined_long_part_length'):
        Entropy(uuid_joined_long_part_length=0)


def test_a_mean_word_length_below_zero_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='uuid_joined_min_mean_word_length'):
        Entropy(uuid_joined_min_mean_word_length=-1)


def test_the_edges_of_the_settings_are_accepted() -> None:
    assert Entropy(uuid_joined_long_part_length=1).uuid_joined_long_part_length == 1
    assert Entropy(uuid_joined_min_mean_word_length=0).uuid_joined_min_mean_word_length == 0


U, V = pair('uuid_joined')


@pytest.mark.parametrize('value', ['uploads/file.png', f'x{U}', f'{U}:{V}', f'{U}@{V}', f'{U}.{V}', f'{U}.{V}.{U}'])
def test_a_value_that_is_no_uuid_joined_to_plain_parts(value: str) -> None:
    assert not uuid_joined(value, UuidJoinBounds())


@pytest.mark.parametrize(
    'value', [f'{U}/{V}', f'./{U}', f'job:{U}', f'run={U}.log', f'u/{U}', f'u@{U}', f'uploads/{U.upper()}.png']
)
def test_a_value_that_is_a_uuid_joined_to_plain_parts(value: str) -> None:
    assert uuid_joined(value, UuidJoinBounds())


@pytest.mark.parametrize('value', LEFT)
def test_the_default_rules_return_the_line_as_written_on_both_passes(value: str) -> None:
    text, _ = line(value)
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redacted == text
    assert redactor.redact(redacted) == text
