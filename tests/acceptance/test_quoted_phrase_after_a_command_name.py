"""Acceptance tests of how the default rules read a quoted phrase after `pwd` or `passwd`, through the public API.

`pwd` and `passwd` are naming words and shell command names, so a quoted value some words after
either is usually the next command or a description. After them a quoted value that holds a blank
is read only right after the word, while a one-token quoted value, a value after a separator and the
token right after the word keep their reading. Every password, hex key and uuid is built from parts
at run time.
"""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

PW = 'Xk9m' + 'Q2vL' + '7pW4'
"""A made-up password of letters and digits, one token."""
PH = 'blue river ' + 'stone 42'
"""A made-up passphrase, a password with blanks in it."""
HEX = '3e5c7a1f' + '9d3b5e7c' + '1a3f5d7b' + '9e1c3a5f'
"""Thirty-two made-up lowercase hex digits."""
UUID = '7f8ab19d' + '-d5b6-9c5b-' + '5517-51c6a3c01d10'
"""A made-up uuid."""

Finding = tuple[str, str]


def run(text: str, redactor: Redactor | None = None) -> tuple[str, list[Finding]]:
    """Redact the text and assert that a second call changes nothing.

    Returns:
        The output and the findings, each finding as its text and its kind.
    """
    redactor = redactor or Redactor(default_rules())
    redaction = redactor.redact_with_findings(text)
    assert redactor.redact(redaction.text) == redaction.text
    return redaction.text, [(text[f.start : f.end], f.kind) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        'Run `pwd` and then `git status --short` here.',
        'Run `pwd` and `echo hello world` next.',
        'Run `passwd` and then `chage -l deploy` to check.',
        'Run PWD and `kubectl get pods` now.',
        'Run `pwd` and `nautilus .` now.',
        'CMD ["pwd", "ignored argument 1"]',
        'exec.Command("passwd", "--expire deploy-user1")',
        '| **pwd** | "Print working directory 1" |',
    ],
)
def test_a_command_or_a_description_after_pwd_or_passwd_comes_back_as_written(text: str) -> None:
    assert run(text) == (text, [])


@pytest.mark.parametrize(
    'text',
    [
        f'Run `pwd` and then `{PH}` here.',
        f'pwd for the wifi "{PH}"',
        f'passwd for the wifi "{PH}"',
        f'pwd for prod “{PH}”',
        f'**pwd:** "{PH}"',
        f'pwd -> "{PH}"',
        f'pwd and `ls -l` for db: {PW}',
    ],
)
def test_a_passphrase_quoted_after_pwd_and_not_right_after_it_comes_back_as_written(text: str) -> None:
    """The documented cost: the rules leave such a passphrase to the model."""
    assert run(text) == (text, [])


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Run `pwd` and then `{PW}` here.', [(PW, Kind.PASSWORD)]),
        (f'passwd for the root account "{PW}"', [(PW, Kind.PASSWORD)]),
        (f'the pwd for staging is `{PW}`', [(PW, Kind.PASSWORD)]),
        (f'pwd `{PW}`', [(PW, Kind.PASSWORD)]),
        (f'pwd is "{PH}"', [(PH, Kind.PASSWORD)]),
        (f'| pwd | "{PH}" |', [(PH, Kind.PASSWORD)]),
        (f"'passwd' => '{PH}'", [(PH, Kind.PASSWORD)]),
        (f'passwd => "{PH}"', [(PH, Kind.PASSWORD)]),
        (f'pwd “{PH}”', [(PH, Kind.PASSWORD)]),
        (f'pwd: {PW}', [(PW, Kind.PASSWORD)]),
        (f'pwd={PW}', [(PW, Kind.PASSWORD)]),
        (f'pwd {PW}', [(PW, Kind.PASSWORD)]),
        (f'pwd: "{PH}"', [(PH, Kind.PASSWORD)]),
        (f'pwd for the db: "{PH}"', [(PH, Kind.PASSWORD)]),
        (f"pwd for O'Brien's box: {PW}", [(PW, Kind.PASSWORD)]),
        (f'password for staging is `{PW}`', [(PW, Kind.PASSWORD)]),
        (f'the token for prod `{PW}`', [(PW, Kind.TOKEN)]),
        (f'pwd and token "{PH}"', [(PH, Kind.TOKEN)]),
        ('secret: `nautilus .`', [('nautilus .', Kind.SECRET)]),
    ],
)
def test_a_value_right_after_the_word_after_a_separator_or_of_one_token_keeps_its_finding(
    text: str, expected: list[Finding]
) -> None:
    assert run(text)[1] == expected


def stand_in() -> Redactor:
    """Return a redactor whose only step is a stand-in model reporting the hex key and the uuid, vetoed by the allowlist."""
    return Redactor([veto(FakeStage('model', values={HEX: Kind.TOKEN, UUID: Kind.TOKEN}), by=Allowlist())])


@pytest.mark.parametrize(
    'text',
    [f'pwd for the vault "{HEX} second half"', f'pwd for backups "{UUID} rotate weekly"'],
    ids=['hex key', 'uuid'],
)
def test_a_model_finding_on_a_harmless_shape_inside_a_freed_phrase_is_dropped(text: str) -> None:
    """The allowlist reads the values after a naming word through the same search, so it marks the shape."""
    assert run(text, stand_in()) == (text, [])


def test_a_model_finding_on_a_hex_key_in_a_phrase_right_after_the_word_stands() -> None:
    text = f'pwd "{HEX} second half"'

    assert run(text, stand_in()) == ('pwd "[redacted token 1] second half"', [(HEX, Kind.TOKEN)])
