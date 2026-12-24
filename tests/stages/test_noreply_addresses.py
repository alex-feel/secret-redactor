"""Tests of the account no-reply address shape and of the scan that finds mail addresses in a text."""

import time

import pytest

from secret_redactor.stages._harmless import mail_addresses
from secret_redactor.stages._harmless import noreply_address
from tests.stages.address_values import ACCOUNT_ID
from tests.stages.address_values import ADDRESS
from tests.stages.address_values import DASHED
from tests.stages.address_values import DIGIT_LOGIN
from tests.stages.address_values import mixed_key
from tests.stages.address_values import mixed_login
from tests.stages.address_values import noreply

MEGABYTE = 1 << 20


@pytest.mark.parametrize(
    'value',
    [
        ADDRESS,
        f'<{ADDRESS}>',
        DASHED,
        f'<{DASHED}>',
        noreply('a'),
        noreply('.'),
        noreply('_'),
        noreply(mixed_login(1, 39)),
        noreply(mixed_login(1, 39) + '[bot]'),
        noreply('jdoe-'),
        noreply('jdoe_'),
        noreply('j.doe_dev'),
        noreply('.jdoe'),
        noreply('_jdoe'),
        noreply('jdoe', 'noreply.example.com'),
        noreply('jdoe', 'mail.noreply.users.example.com'),
        noreply('jdoe', 'Users.noreply.Example.COM'),
        noreply('jdoe', 'users.noreply..com'),
    ],
)
def test_an_account_no_reply_address_is_accepted(value: str) -> None:
    assert noreply_address(value)


@pytest.mark.parametrize(
    'value',
    [
        'jdoe-dev+abc@users.noreply.example.com',
        f'x{ADDRESS}',
        '٤٨+jdoe@users.noreply.example.com',
        f'{ACCOUNT_ID}+@users.noreply.example.com',
        f'{ACCOUNT_ID}++jdoe@users.noreply.example.com',
        noreply(mixed_login(2, 40)),
        noreply('jdoe.'),
        noreply('-jdoe'),
        noreply('-'),
        noreply('josé'),
        noreply('jdoe[BOT]'),
        noreply('jdoe[bot][bot]'),
        noreply('jdoe', 'users.example.com'),
        noreply('jdoe', 'users.example.noreply'),
        noreply('jdoe', 'noreply'),
        noreply('jdoe', 'users.no-reply.example.com'),
        noreply('jdoe', 'users.NOREPLY.example.com'),
        noreply('jdoe', 'users.Noreply.example.com'),
        noreply('jdoe', 'users.noreplyx.example.com'),
        noreply('jdoe', 'users.xnoreply.example.com'),
        noreply('jdoe', 'users-noreply.example.com'),
        noreply('jdoe', 'noreply-users.example.com'),
        f'{ADDRESS}.',
        f'{ADDRESS}-',
        f'{ADDRESS}:25',
        f'<<{ADDRESS}>>',
        f'<{ADDRESS}',
        f'{ADDRESS}>',
        f'< {ADDRESS}>',
    ],
)
def test_a_neighbor_of_the_no_reply_shape_is_refused(value: str) -> None:
    assert not noreply_address(value)


def fewest_seconds(value: str) -> float:
    """Return the fewest seconds of three readings of a value by the shape test, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        noreply_address(value)
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_the_host_test_reads_a_long_value_in_time_that_does_not_grow_with_its_square() -> None:
    body = '1+a@' + 'noreply.' * ((128 * 1024) // len('noreply.'))
    refused = body + '!'
    accepted = body + 'x'
    assert not noreply_address(refused)
    assert noreply_address(accepted)

    assert fewest_seconds(refused) <= 20 * max(fewest_seconds(accepted), 0.0005)


def found(text: str) -> list[str]:
    return [text[start:end] for start, end in mail_addresses(text)]


@pytest.mark.parametrize(
    'text',
    [
        ADDRESS,
        f'see {ADDRESS}',
        f'<{ADDRESS}>',
        f'({ADDRESS})',
        f'[{ADDRESS}]',
        f'"{ADDRESS}"',
        f"'{ADDRESS}'",
        f'`{ADDRESS}`',
        f'author={ADDRESS}',
        f'mailto:{ADDRESS}',
        f'MAILTO:{ADDRESS}',
    ],
)
def test_the_scan_yields_an_address_that_stands_apart_without_its_brackets(text: str) -> None:
    assert found(text) == [ADDRESS]


def test_the_scan_yields_a_bot_account_no_reply_address_of_a_co_author_line() -> None:
    bot_address = noreply('deploy-helper[bot]')

    assert found(f'Co-authored-by: deploy-helper[bot] <{bot_address}>') == [bot_address]


@pytest.mark.parametrize('text', [f'Contact:{ADDRESS}', f'/{ADDRESS}', f'x@{ADDRESS}', f'%{ADDRESS}', f'Mailto:{ADDRESS}'])
def test_the_scan_yields_nothing_after_a_character_that_refuses_the_run(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('glued', ['x', '.', '_', '+', '-'])
def test_a_character_glued_before_an_ordinary_login_belongs_to_the_plain_run(glued: str) -> None:
    assert found(f'see {glued}{ADDRESS}') == [glued + ADDRESS]


@pytest.mark.parametrize('glued', ['x', '.', '_', '+', '-'])
def test_a_character_glued_before_a_login_with_digits_between_letters_leaves_nothing(glued: str) -> None:
    assert found(f'see {glued}{DIGIT_LOGIN}') == []


def test_a_digit_glued_before_the_id_makes_a_longer_id() -> None:
    assert found(f'see 7{ADDRESS}') == [f'7{ADDRESS}']


@pytest.mark.parametrize('after', ['_x', '%', '+', '@x', '- '])
def test_the_scan_yields_nothing_when_a_refusing_character_follows_the_host(after: str) -> None:
    assert found(f'see {ADDRESS}{after}') == []


@pytest.mark.parametrize('after', ['x', '7', '-x'])
def test_a_letter_or_a_digit_after_the_host_makes_a_longer_host(after: str) -> None:
    assert found(f'see {ADDRESS}{after} today') == [ADDRESS + after]


@pytest.mark.parametrize('after', ['.', ',', ';', ':', '>', ')', '"', '`'])
def test_the_scan_yields_the_address_before_a_mark(after: str) -> None:
    assert found(f'see {ADDRESS}{after} today') == [ADDRESS]


def test_the_scan_yields_a_plain_address_of_another_shape() -> None:
    assert found('write to alice@example.com today') == ['alice@example.com']


def test_the_scan_yields_nothing_for_a_reply_key_on_a_reply_host() -> None:
    assert found(f'write to reply+{mixed_key(1, 44)}@reply.example.com today') == []


@pytest.mark.parametrize('unit', ['a', 'a@', 'a@a.', '1+a@noreply.', 'mailto:'])
def test_the_scan_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    assert found(unit * (MEGABYTE // len(unit))) == []
