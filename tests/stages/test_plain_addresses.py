"""Tests of the plain mail address shape, whose parts are words and digits, and of the scan that finds it."""

import pytest

from secret_redactor.stages._harmless import mail_addresses
from secret_redactor.stages._harmless import plain_address
from tests.stages.address_values import OLDER_FORM
from tests.stages.address_values import PLAIN
from tests.stages.address_values import digits
from tests.stages.address_values import hex_key
from tests.stages.address_values import mixed_key
from tests.stages.address_values import noreply

MEGABYTE = 1 << 20


def test_three_parts_make_a_plain_address_and_two_do_not() -> None:
    assert plain_address('a@b.c')
    assert plain_address('alice@example.com')
    assert not plain_address('-@b.c')


def test_a_host_needs_a_dot() -> None:
    assert not plain_address('alice@localhost')
    assert not plain_address('alice@example')


def test_a_part_of_letters_then_digits_is_plain() -> None:
    assert plain_address('team42@example.com')


def test_a_part_of_digits_then_letters_is_not_plain() -> None:
    assert not plain_address('alice@2fa.example.com')


def test_a_part_of_letters_around_digits_is_not_plain() -> None:
    assert not plain_address('j0hn@example.com')


@pytest.mark.parametrize('value', ['jane_doe@example.com', 'jane.doe@example.com'])
def test_an_underscore_and_a_dot_separate_parts(value: str) -> None:
    assert plain_address(value)


def test_a_lowercase_bot_suffix_is_read_as_a_separator() -> None:
    assert plain_address('deploy-helper[bot]@example.com')
    assert not plain_address('deploy-helper[BOT]@example.com')


def test_a_letter_outside_ascii_is_no_plain_letter() -> None:
    assert not plain_address('josé@example.com')


def test_one_pair_of_angle_brackets_is_read_and_a_lone_bracket_or_two_pairs_are_not() -> None:
    assert plain_address('<alice@example.com>')
    assert not plain_address('<alice@example.com')
    assert not plain_address('alice@example.com>')
    assert not plain_address('<<alice@example.com>>')


def test_capitals_are_letters() -> None:
    assert plain_address('Alice.Doe@Example.COM')


@pytest.mark.parametrize(
    'value',
    [
        f'alice+{digits(1, 8)}@example.com',
        f'notify+{digits(2, 20)}@example.com',
        PLAIN,
        OLDER_FORM,
        f'x{noreply("jdoe")}',
        f'mira.stone+orders{digits(3, 10)}@mail.example.org',
        'alice+inbox@example.com',
        'alice@example..com',
        'alice@10.0.0.1',
        '-@b.c.d',
        '.@a.b.c',
    ],
)
def test_a_tagged_or_dotted_address_of_plain_parts_is_plain(value: str) -> None:
    assert plain_address(value)


def test_a_mixed_tag_is_not_plain() -> None:
    assert not plain_address(f'alice+{mixed_key(1, 24)}@example.com')


def test_a_hex_tag_is_not_plain() -> None:
    assert not plain_address(f'alice+{hex_key(2)}@example.com')


def test_a_reply_key_is_not_plain() -> None:
    assert not plain_address(f'reply+{mixed_key(3, 44)}@reply.example.com')


def test_a_verp_list_address_is_not_plain() -> None:
    assert not plain_address('list-bounces+jdoe=example.org@lists.example.net')


@pytest.mark.parametrize(
    'value',
    [
        '+@b.c',
        '[bot]@example.com',
        'a[bot][bot]@example.com',
        '< alice@example.com>',
        'a%b@example.com',
        'a/b@example.com',
        'a=b@example.com',
        "o'neil@example.com",
        'a@b@example.com',
        'alice@example.com-',
        'alice@example.com.',
        'alice@example.com:25',
    ],
)
def test_an_edge_of_the_plain_shape_is_refused(value: str) -> None:
    assert not plain_address(value)


def found(text: str) -> list[str]:
    return [text[start:end] for start, end in mail_addresses(text)]


@pytest.mark.parametrize(
    'text',
    [f'Reply to {PLAIN} for billing.', f'<{PLAIN}>', f'({PLAIN})', f'email={PLAIN}', f'mailto:{PLAIN}'],
)
def test_the_scan_yields_a_plain_address(text: str) -> None:
    assert found(text) == [PLAIN]


def test_the_scan_yields_the_run_after_the_equals_sign_of_a_verp_list_address() -> None:
    assert found('Return-Path: <list-bounces+jdoe=example.org@lists.example.net>') == ['example.org@lists.example.net']


@pytest.mark.parametrize('text', [f'Contact:{PLAIN}', f'GET /users/profile/{PLAIN} failed'])
def test_the_scan_yields_nothing_after_a_colon_or_a_slash(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'value',
    [
        'a' * MEGABYTE,
        'a@' + 'a-' * (MEGABYTE // 2) + '!',
        'a@a.' + '.' * MEGABYTE + '!',
    ],
    ids=['letters', 'dashed host', 'dotted host'],
)
def test_the_plain_test_refuses_a_megabyte_of_repetition(value: str) -> None:
    assert not plain_address(value)


def test_the_plain_test_accepts_a_megabyte_of_dotted_parts() -> None:
    assert plain_address('a.' * (MEGABYTE // 2) + 'a@example.com')


@pytest.mark.parametrize('unit', ['a', 'a@', 'a@a.', 'mailto:', '.a'])
def test_the_scan_finds_nothing_in_a_megabyte_of_repetition(unit: str) -> None:
    assert found(unit * (MEGABYTE // len(unit))) == []


def test_the_scan_yields_every_address_of_a_megabyte_of_addresses() -> None:
    unit = ' a@a.a'
    count = MEGABYTE // len(unit)

    assert len(found(unit * count)) == count
