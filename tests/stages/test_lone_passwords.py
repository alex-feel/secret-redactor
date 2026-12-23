"""Tests of `LonePasswords`, the rule stage that finds a password standing alone beside an account."""

import random
import re
from typing import SupportsIndex

import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Stage
from secret_redactor.stages import LonePasswords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import default_rules
from secret_redactor.stages import lone_passwords
from secret_redactor.stages._text import TextView
from tests.stages.pattern_lint import lint_violations

LOWER = 'abcdefghijkmnpqrstuvwxyz'
UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
DIGITS = '23456789'
EMAIL = 'anna.lee@example.com'
ADDRESS = 'Alice.Doe+Inbox7@example.com'
"""An address whose `+` gives it the password shape."""
PLAIN_ADDRESS = 'Bob.Ray8@example.org'
"""An address with no `+` and no `%`: it has the shape only once a `,`, `;`, `!` or `?` follows it."""
FENCE = '`' * 3


def shaped(rng: random.Random, mark: str, *, length: int = 12, at: int = 6) -> str:
    """Make a value of the password shape.

    Returns:
        Lowercase letters, one capital and one digit in a seeded order, with `mark` inserted at `at`.
    """
    chars = [rng.choice(LOWER) for _ in range(length - 3)] + [rng.choice(UPPER), rng.choice(DIGITS)]
    rng.shuffle(chars)
    chars.insert(at, mark)
    return ''.join(chars)


RNG = random.Random(20261222)
V = shaped(RNG, RNG.choice('!%*&^~'))
"""A value of 12 characters with the four classes and one counted mark."""
QUARTZ = RNG.choice(UPPER) + ''.join(RNG.choice(LOWER) for _ in range(5)) + RNG.choice(DIGITS) + '!'
"""An 8-character value that ends in `!`: `PasswordShapes` alone drops the mark and reports nothing."""


def found(text: str, stage: LonePasswords | None = None) -> list[str]:
    spans = (stage or LonePasswords()).detect(text)
    assert all(span.kind == Kind.PASSWORD for span in spans)
    return [text[span.start : span.end] for span in spans]


def span(value: str) -> str:
    return f'`{value}`'


ACCOUNT_WORDS = (
    'account',
    'accounts',
    'username',
    'user name',
    'sign in',
    'sign-in',
    'log in',
    'log-in',
    'аккаунт',
    'учётная запись',
    'учетная запись',
    'credentials',
    'login',
    'password',
    'TEST ACCOUNTS',
    'УЧЕТНАЯ ЗАПИСЬ',
)

REPORTED = {
    'form A': f'Here are the credentials for the staging site:\n`{EMAIL}`\n`{V}`',
    'email span above': f'`{EMAIL}`\n`{V}`',
    'email and value bare': f'{EMAIL}\n{V}',
    'email below': f'`{V}`\n`{EMAIL}`',
    'inside a fenced block': f'{FENCE}\n{EMAIL}\n{V}\n{FENCE}',
    'blank line between': f'`{EMAIL}`\n\n`{V}`',
    'login span above': f'`anna_lee`\n`{V}`',
    'word 3 lines above, text between': f'account\nsee the notes\nand then\n`{V}`',
    'word 3 lines above, blanks between': f'account\n\n\n`{V}`',
    'word before the value on its line': f'account `{V}`',
    'login label and a login span before it': f'login: `anna` `{V}`',
    'inside a sentence after sign in': f'Sign in with `{V}` today.',
    'table cell': f'| account | `{V}` |',
    'login span and slash under an account line': f'Account:\n`anna` / `{V}`',
    'crlf line breaks': f'`{EMAIL}`\r\n`{V}`',
    'value indented under a bare email': f'{EMAIL}\n    {V}',
    'word joined by a dash': f'db-password\n`{V}`',
    'word inside a URL': f'see https://example.com/login\n`{V}`',
    'word after a placeholder on the line above': f'[redacted token 1] and the password:\n`{V}`',
    'word after a placeholder on its line': f'[redacted token 1] account `{V}`',
}


@pytest.mark.parametrize('text', REPORTED.values(), ids=REPORTED.keys())
def test_a_lone_value_beside_an_account_is_reported(text: str) -> None:
    assert found(text) == [V]


@pytest.mark.parametrize('word', ACCOUNT_WORDS)
def test_each_account_word_on_the_line_above_opens_the_context(word: str) -> None:
    assert found(f'{word}\n`{V}`') == [V]


@pytest.mark.parametrize('text', [f'{EMAIL}\n{QUARTZ}', f'`{EMAIL}`\n`{QUARTZ}`'], ids=['bare', 'in a span'])
def test_a_value_that_fills_its_line_keeps_its_last_mark(text: str) -> None:
    assert found(text) == [QUARTZ]


@pytest.mark.parametrize('mark', list('!$%*=&^~;,?'))
def test_a_value_holding_any_counted_mark_is_reported(mark: str) -> None:
    value = shaped(random.Random(mark), mark, at=0 if mark == '=' else 6)

    assert found(f'`{EMAIL}`\n`{value}`') == [value]


NO_ADDRESS = {
    'address, colon and value as one token': span(f'{ADDRESS}:{V}'),
    'address and two periods': span(f'{ADDRESS}..'),
    'address, a period and more text': span(f'{ADDRESS}.Zx9'),
    'address and an equals sign': span(f'{ADDRESS}='),
    'address and an ampersand': span(f'{ADDRESS}&'),
    'address and an asterisk': span(f'{ADDRESS}*'),
    'address and a port': span(f'{ADDRESS}:8080'),
    'asterisk before an address': span(f'*{ADDRESS}'),
    'exclamation mark before an address': span(f'!{ADDRESS}'),
    'comma before an address': span(f',{ADDRESS}'),
    'host with no dot': span('Alice.Doe+Inbox7@example'),
    'last label with a digit': span('Alice.Doe+Inbox7@example.c0m'),
    'two at signs': span('Alice.Doe+Inbox7@desk@example.com'),
    'underscore in the host': span('Alice.Doe+Inbox7@ex_ample.com'),
    'empty host label': span('Alice.Doe+Inbox7@example..com'),
    'host label of 64 characters': span(f'Alice.Doe+Inbox7@{"a" * 64}.com'),
    'asterisk in the local part': span('Alice*Doe7@example.com'),
    'dollar in the local part': span('Alice$Doe7@example.com'),
}


@pytest.mark.parametrize('value', NO_ADDRESS.values(), ids=NO_ADDRESS.keys())
def test_a_value_that_is_no_mail_address_by_the_test_is_reported(value: str) -> None:
    assert found(f'`{EMAIL}`\n{value}') == [value[1:-1]]


@pytest.mark.parametrize(
    'value', [f'{ADDRESS}:{V}', f'{ADDRESS}..', f'{ADDRESS}?!'], ids=['address colon value', 'two periods', 'two marks']
)
def test_a_bare_value_that_is_no_mail_address_is_reported_under_a_bare_email(value: str) -> None:
    assert found(f'{EMAIL}\n{value}') == [value]


LEFT = {
    'span under a lead with no word': f'Run this:\n`{V}`',
    'bare under a lead with no word': f'Run this:\n{V}',
    'double backticks': f'`{EMAIL}`\n``{V}``',
    'triple backticks': f'`{EMAIL}`\n{FENCE}{V}{FENCE}',
    'two spans on a line with no word': f'Here: `{EMAIL}` `{V}`',
    'bare login line above': f'anna_lee\n`{V}`',
    'login of digits only': f'`12345678`\n`{V}`',
    'two blanks in user name': f'User  name\n`{V}`',
    'two blanks in a Russian word': f'учетная  запись\n`{V}`',
    'tab in user name': f'User\tname\n`{V}`',
    'word inside a longer word': f'accountant\n`{V}`',
    'word with a digit after it': f'account2\n`{V}`',
    'word with an underscore before it': f'user_password\n`{V}`',
    'word 4 lines above, text between': f'account\nsee the notes\nand then\nthis too\n`{V}`',
    'word 4 lines above, blanks between': f'account\n\n\n\n`{V}`',
    'word after the value on its line': f'`{V}` for the account',
    'word on the line below': f'`{V}`\naccount',
    'bare value inside a sentence': f'Sign in as {EMAIL} with {V} today.',
    'bare table row': f'| user | {EMAIL} | {V} |',
    'bare login and slash': f'anna / {V}',
    'bare login and slash under an account line': f'Account:\nanna / {V}',
    'email as a list item': f'* `{EMAIL}`\n`{V}`',
    'email with a colon after it': f'{EMAIL}:\n`{V}`',
    'email inside a sentence': f'Write to {EMAIL} today\n`{V}`',
    'email two lines away with text between': f'`{EMAIL}`\nsee the notes\n`{V}`',
    'lone carriage return': f'`{EMAIL}`\r`{V}`',
    'double quotes in a span': f'`{EMAIL}`\n`"{V}"`',
    'single quotes in a span': f"`{EMAIL}`\n`'{V}'`",
    'quote after the value in a span': f'`{EMAIL}`\n`{V}"`',
    'single quotes bare': f"{EMAIL}\n'{V}'",
    'double quotes in a span under an account line': f'Account:\n`"{V}"`',
}


@pytest.mark.parametrize('text', LEFT.values(), ids=LEFT.keys())
def test_a_value_not_placed_or_with_no_account_nearby_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('mark', list('/\\()[]{}<>'))
def test_a_value_holding_a_structural_mark_is_left(mark: str) -> None:
    value = shaped(random.Random(mark), '!', at=3)
    value = value[:8] + mark + value[8:]

    assert found(f'`{EMAIL}`\n`{value}`') == []


@pytest.mark.parametrize('separator', ['=', ':'])
def test_a_value_split_as_an_assignment_is_left(separator: str) -> None:
    rest = shaped(random.Random(separator), '!', length=8, at=5)

    assert found(f'`{EMAIL}`\n`Ab{separator}{rest}`') == []


MARKS = '.,;:!?'
MAIL = {
    'bare under a bare email': f'{EMAIL}\n{ADDRESS}',
    'span under an email span': f'`{EMAIL}`\n`{ADDRESS}`',
    'bare under an account line': f'Account:\n{ADDRESS}',
    'span under an account line': f'Account:\n`{ADDRESS}`',
    'span after an account word': f'account `{ADDRESS}`',
    'inside a fenced block': f'{FENCE}\n{EMAIL}\n{ADDRESS}\n{FENCE}',
    'percent in the local part': '`anna.lee@example.com`\n`Alice%Doe7@example.org`',
    'short address': f'`{EMAIL}`\n`A1+b@c.de`',
    'capital login under a noreply host': f'`{EMAIL}`\n`12345+AnnaLee7@users.noreply.example.com`',
    'host label of 63 characters': f'`{EMAIL}`\n`Alice.Doe+Inbox7@{"a" * 63}.com`',
    'percent address and a period': f'`{EMAIL}`\n`Alice%Doe7@example.org.`',
    'short address and an exclamation mark': f'`{EMAIL}`\n`A1+b@c.de!`',
    'address in quotes': f'`{EMAIL}`\n`"{ADDRESS}"`',
    'address in parentheses': f'`{EMAIL}`\n`({ADDRESS})`',
    **{f'bare, {mark} after it': f'{EMAIL}\n{ADDRESS}{mark}' for mark in MARKS},
    **{f'span, {mark} after it': f'`{EMAIL}`\n`{ADDRESS}{mark}`' for mark in MARKS},
    **{f'span under an account line, {mark} after it': f'Account:\n`{ADDRESS}{mark}`' for mark in MARKS},
    **{f'plain address bare, {mark} after it': f'{EMAIL}\n{PLAIN_ADDRESS}{mark}' for mark in ',;!?'},
    **{f'plain address under an account line, {mark} after it': f'Account:\n`{PLAIN_ADDRESS}{mark}`' for mark in ',;!?'},
    **{f'plain address, {tail!r} after it': f'`{EMAIL}`\n`{PLAIN_ADDRESS}{tail}`' for tail in ('', '.', ':')},
    'three plain addresses under test accounts': (
        'Test accounts:\nBob.Ray8@example.org,\nCid.Moe9@example.org;\nDan.Poe3@example.org'
    ),
    'three plain addresses in spans under test accounts': (
        'Test accounts:\n`Bob.Ray8@example.org,`\n`Cid.Moe9@example.org;`\n`Dan.Poe3@example.org`'
    ),
}


@pytest.mark.parametrize('text', MAIL.values(), ids=MAIL.keys())
def test_a_mail_address_alone_or_with_one_sentence_mark_after_it_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'reported'),
    [
        (f'`{ADDRESS}`\n`{V}`', [V]),
        (f'`{V}`\n`{ADDRESS}`', [V]),
        (f'`{ADDRESS}.`\n`{V}`', [V]),
        (f'`{ADDRESS},`\n`{V}`', []),
    ],
    ids=['address above', 'address below', 'address and a period above', 'address and a comma above'],
)
def test_an_address_beside_a_value_opens_the_context_as_an_email_or_a_login(text: str, reported: list[str]) -> None:
    assert found(text) == reported


PLACEHOLDERS = {
    'password placeholder on the line above': f'[redacted password 1]\n`{V}`',
    'password placeholder in a span above': f'`[redacted password 1]`\n`{V}`',
    'password placeholder three lines above': f'[redacted password 1]\nsee the notes\nand then\n`{V}`',
    'password placeholder before the value on its line': f'[redacted password 1] `{V}`',
    'word before a placeholder on the line above': f'password: [redacted password 1]\n`{V}`',
    'word glued to a placeholder': f'[redacted token 1]login\n`{V}`',
    'word before a placeholder on its line': f'account [redacted token 1] `{V}`',
    'value line holding a placeholder under an email': f'`{EMAIL}`\n`{V}` [redacted token 1]',
    'email placeholder in a span above': f'`[redacted email 1]`\n`{V}`',
    'email placeholder above': f'[redacted email 1]\n`{V}`',
    'email placeholder in a span under an account line': f'Account:\n`[redacted email 1]`\n`{V}`',
    'email placeholder under an account line': f'Account:\n[redacted email 1]\n`{V}`',
}


@pytest.mark.parametrize('text', PLACEHOLDERS.values(), ids=PLACEHOLDERS.keys())
def test_nothing_in_or_before_a_placeholder_opens_the_context(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('above', ['`ph-token-1-x`', 'ph-password-1-x'])
def test_a_placeholder_of_a_login_like_form_opens_nothing(above: str) -> None:
    stage = LonePasswords(placeholder=PlaceholderFormat('ph-{kind}-{n}-x'))

    assert found(f'{above}\n`{V}`', stage) == []


SHORTCUT = 'Ctrl+Shift+F11'
OTHER_SHORTCUT = 'Cmd+Option+F3'
VERSION = 'v2.4.1-rc1'


def test_two_lone_spans_of_the_shape_on_neighboring_lines_open_the_context_for_each_other() -> None:
    assert found(f'`{SHORTCUT}`\n`{OTHER_SHORTCUT}`') == [SHORTCUT, OTHER_SHORTCUT]


def test_a_version_span_opens_the_context_for_a_span_below_it() -> None:
    assert found(f'`{VERSION}`\n`{SHORTCUT}`') == [SHORTCUT]


@pytest.mark.parametrize('text', [f'{SHORTCUT}\n{OTHER_SHORTCUT}', f'{VERSION}\n{SHORTCUT}'], ids=['shortcuts', 'version'])
def test_the_same_lines_written_bare_report_nothing(text: str) -> None:
    assert found(text) == []


def test_a_wider_reach_reads_a_word_further_above() -> None:
    text = f'account\nsee the notes\nand then\nthis too\n`{V}`'

    assert found(text) == []
    assert found(text, LonePasswords(reach=4)) == [V]


def test_a_reach_below_one_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='reach must be at least 1'):
        LonePasswords(reach=0)


def test_a_minimum_length_below_one_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='min_length must be at least 1'):
        LonePasswords(min_length=0)


def test_a_value_shorter_than_the_minimum_length_is_left() -> None:
    assert found(f'`{EMAIL}`\n`{V}`', LonePasswords(min_length=13)) == []


def test_caller_naming_words_open_the_context_through_their_own_pair_words() -> None:
    stage = LonePasswords(naming_words=NamingWords(pairs=['zugang']))

    assert found(f'Zugang\n`{V}`', stage) == [V]
    assert found(f'login\n`{V}`', stage) == []
    assert found(f'account\n`{V}`', stage) == [V]


@pytest.mark.parametrize('text', [*REPORTED.values(), f'`{SHORTCUT}`\n`{OTHER_SHORTCUT}`'])
def test_a_second_detect_on_the_replaced_text_finds_nothing(text: str) -> None:
    stage = LonePasswords()
    replaced = text
    for found_span in reversed(stage.detect(text)):
        replaced = replaced[: found_span.start] + '[redacted password 1]' + replaced[found_span.end :]

    assert replaced != text
    assert stage.detect(replaced) == []


def test_the_patterns_of_the_stage_pass_the_shape_lint() -> None:
    stage = LonePasswords()
    patterns = [lone_passwords._EMAIL, lone_passwords._LOGIN, stage._account_word]

    assert all(isinstance(pattern, re.Pattern) for pattern in patterns)
    for pattern in patterns:
        assert lint_violations(pattern.pattern) == [], pattern.pattern


def test_the_pattern_of_the_line_gate_passes_the_shape_lint() -> None:
    pattern = LonePasswords()._account_word_start

    assert isinstance(pattern, re.Pattern)
    assert lint_violations(pattern.pattern) == []


MEGABYTE = 1_000_000
UNITS = {
    'hand-over block': f'Here are the credentials:\n`{EMAIL}`\n`{V}`\n',
    'prose': 'The build finished and the notes are ready for the next review.\n',
    'one word per line': 'k3mPq7Rz2xWa\n',
    'bare value per line': f'{V}\n',
    'account line and three bare values': f'Account:\n{V}\n{QUARTZ}\n{V}\n',
    'account word, 50 blank lines and a value': 'Account:' + '\n' * 51 + f'`{V}`\n',
}


@pytest.mark.parametrize('unit', UNITS.values(), ids=UNITS.keys())
def test_the_stage_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    spans = LonePasswords().detect(text)

    assert len(spans) <= text.count('\n') + 1


class CountedText(str):
    """A text that counts the characters its searches for a line break read."""

    read = 0

    def find(self, sub: str, start: SupportsIndex | None = None, end: SupportsIndex | None = None, /) -> int:
        found = super().find(sub, start, end)
        if sub == '\n':
            first = 0 if start is None else int(start)
            last = len(self) if end is None else int(end)
            self.read += (last if found < 0 else found + 1) - first
        return found


NO_LINE_CAN_HOLD_ONE = {
    'prose with no account': UNITS['prose'],
    'account lines and no value of the shape': f'Account:\n`{EMAIL}`\nThe build finished today.\n`anna_lee`\n',
    'values of the shape and no account': f'{V}\nThe build finished today.\n`{QUARTZ}`\n\n',
}


@pytest.mark.parametrize('unit', NO_LINE_CAN_HOLD_ONE.values(), ids=NO_LINE_CAN_HOLD_ONE.keys())
def test_a_megabyte_where_no_line_can_hold_a_lone_password_is_never_scanned_for_candidates(unit: str) -> None:
    text = CountedText(unit * (MEGABYTE // len(unit)))

    assert LonePasswords().detect(text) == []
    assert text.read == 0


def test_a_span_on_a_line_that_holds_letters_of_another_script_is_read() -> None:
    assert found(f'учётная запись `{V}`') == [V]


def test_a_megabyte_of_hand_over_blocks_is_scanned_once() -> None:
    unit = UNITS['hand-over block']
    text = CountedText(unit * (MEGABYTE // len(unit)))
    one_scan = CountedText(text)
    TextView(one_scan)

    assert len(LonePasswords().detect(text)) == text.count(V)
    assert 0 < text.read <= one_scan.read


OPENERS = (
    'Account:',
    'Use these to sign in:',
    'The password',
    'login',
    f'`{EMAIL}`',
    EMAIL,
    '`anna_lee`',
    'Notes',
    '',
    'Учётная запись',
    'see https://example.com/login',
)
FILLERS = (
    'x',
    'then press',
    '',
    'and the account',
    'password: {v}',
    'db_pass={v}',
    'https://anna:{v}@example.com/a',
    'token {v} login',
    f'`{SHORTCUT}`',
    f'`{VERSION}`',
    '{k}',
    '{k} `{v}`',
    'account {k} `{v}`',
    '`{v}` {k}',
    '`anna_lee`',
    f'`{EMAIL}`',
    '- `{v}`',
    '`{v}` `{w}`',
    'login: `anna` `{v}`',
    '[redacted password 1]',
    '`[redacted token 2]`',
    'password: [redacted secret 3]',
    '[redacted token 4]login',
)


def hand_over_text(seed: int) -> str:
    """Make a hand-over text.

    Returns:
        An opening line, then two to seven lines of lone values, account lines and other lines.
    """
    rng = random.Random(seed)
    lines = [rng.choice(OPENERS)]
    for _ in range(rng.randint(2, 7)):
        draw = rng.random()
        if draw < 0.35:
            lines.append(span(shaped(rng, rng.choice('*!$%&^~;,?+|'), at=rng.randint(1, 10))))
        elif draw < 0.5:
            lines.append(shaped(rng, rng.choice('*!$%&^~;,?+|'), at=rng.randint(1, 10)))
        else:
            filler = rng.choice(FILLERS)
            lines.append(
                filler.format(
                    v=shaped(rng, rng.choice('*!%&^~+|'), at=rng.randint(1, 10)),
                    w=shaped(rng, rng.choice('*!%&^~+|'), at=rng.randint(1, 10)),
                    k=synth.make_pem_block(rng),
                )
            )
    return '\n'.join(lines)


FORMS = {
    'default form': PlaceholderFormat(),
    'login-like form': PlaceholderFormat('ph-{kind}-{n}-x'),
    'word-like form': PlaceholderFormat('Redacted{kind}No{n}x'),
}


def pipeline(name: str, form: PlaceholderFormat) -> list[Stage]:
    if name == 'default rules':
        return default_rules(placeholder=form)
    if name == 'stage alone':
        return [LonePasswords(placeholder=form)]
    return [PrivateKeys(placeholder=form), LonePasswords(placeholder=form)]


@pytest.mark.parametrize('form', FORMS.values(), ids=FORMS.keys())
@pytest.mark.parametrize('name', ['default rules', 'stage alone', 'after private keys'])
def test_a_second_pass_over_generated_hand_over_texts_changes_nothing(name: str, form: PlaceholderFormat) -> None:
    redactor = Redactor(pipeline(name, form), placeholder=form)
    changed = 0
    for seed in range(300):
        once = redactor.redact(hand_over_text(seed))
        changed += once != hand_over_text(seed)
        assert redactor.redact(once) == once, seed

    assert changed > 0


COMPARED = [
    *REPORTED.values(),
    *LEFT.values(),
    *MAIL.values(),
    *(f'`{EMAIL}`\n{value}' for value in NO_ADDRESS.values()),
    *PLACEHOLDERS.values(),
    *(hand_over_text(seed) for seed in range(300)),
]


@pytest.mark.parametrize('reach', [1, 3])
def test_the_line_gate_changes_no_finding_of_the_full_reading(monkeypatch: pytest.MonkeyPatch, reach: int) -> None:
    gated = LonePasswords(reach=reach)
    full = LonePasswords(reach=reach)
    monkeypatch.setattr(full, '_may_hold_a_finding', lambda _text, _lines: True)
    reported = 0
    for text in COMPARED:
        expected = full.detect(text)
        assert gated.detect(text) == expected, text
        reported += bool(expected)

    assert 0 < reported < len(COMPARED)
