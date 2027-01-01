"""Tests of how `Keywords` reads a quoted value after a naming word that is also a shell command name.

`pwd` prints the working directory and `passwd` changes a password, so a quoted value some words
after either is usually the next command or a description. After such a form a quoted value that
holds a blank is read only right after the form; a one-token quoted value, a value after a separator
and the token right after the form keep their reading. Every password is built from parts at run time.
"""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords

PW = 'Xk9m' + 'Q2vL' + '7pW4'
"""A made-up password of letters and digits, one token."""
PH = 'blue river ' + 'stone 42'
"""A made-up passphrase, a password with blanks in it."""
DUMMY = 'Tr0ub4dor' + '&3xyzQ'
"""A made-up password with a mark inside, one token."""
PHRASE = 'two words ' + 'here'
"""A made-up phrase with blanks."""
NBSP = '\u00a0'

Finding = tuple[str, str]


def found(text: str, words: NamingWords | None = None) -> list[Finding]:
    """Return what the stage alone reports in the text, and assert that a second pass changes nothing.

    Returns:
        Each finding as its text and its kind.
    """
    redactor = Redactor([Keywords() if words is None else Keywords(naming_words=words)])
    redaction = redactor.redact_with_findings(text)
    assert redactor.redact(redaction.text) == redaction.text
    return [(text[f.start : f.end], f.kind) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        'Run `pwd` and then `git status --short` here.',
        'Run `pwd` and `echo hello world` next.',
        'Run `passwd` and then `chage -l deploy` to check.',
        'Run PWD and `kubectl get pods` now.',
        'Run `pwd` and `nautilus .` now.',
        f'Run `pwd` and then `{PH}` here.',
        f'pwd for the wifi "{PH}"',
        f'passwd for the wifi "{PH}"',
        'pwd for the wifi "blue\triver"',
        f'pwd for prod “{PH}”',
        f'pwd is now "{PH}"',
        f'pwd, is "{PH}"',
        f'pwd for username "bob-admin" "{PH}"',
        f"'passwd' => nil, 'note' => '{PH}'",
        f'pwd for O\'Brien\'s "{PH}"',
        f'"pwd" and "{PH}"',
        f'pwd || "{PH}"',
        f'pwd set  to "{PH}"',
        f'pwd{NBSP}"{PH}"',
        f'pwd: then "{PH}"',
        f'pwd username "bob-admin" "{PH}"',
        f'pwd and `ls -l` for db: {PW}',
        f'pwd for "a b" then "{PW}"',
        f'pwd for prod " {PW}"',
        f'pwd for prod "{PW} "',
        f"$c['pwd'] => '{PH}'",
        f'pwd, => "{PH}"',
        f'pwd => the "{PH}"',
    ],
    ids=[
        'subcommand after pwd',
        'echo after pwd',
        'command after passwd',
        'command after a bare capital PWD',
        'lone dot after a command word',
        'phrase in a code span some words after',
        'phrase in quotes some words after pwd',
        'phrase in quotes some words after passwd',
        'phrase whose only blank is a tab',
        'phrase in typographic quotes some words after',
        'two connectors',
        'comma before a connector',
        'label value passed over, then other words',
        'hash rocket, then other marks and words',
        'apostrophes inside a word, then a phrase',
        'own quotes, then a word',
        'two bars',
        'two blanks inside a connector',
        'no-break space before the quote',
        'separator whose own value is short, then a phrase',
        'label value right after the word, then a phrase',
        'short phrase some words after, then a separator',
        'short phrase some words after, then one token',
        'only blank at the start',
        'only blank at the end',
        'bracket before the hash rocket',
        'comma before the hash rocket',
        'word after the hash rocket',
    ],
)
def test_a_quoted_value_with_a_blank_that_does_not_stand_right_after_a_command_form_is_not_read(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'**pwd:** "{PH}"',
        f'"pwd" "{PH}"',
        f"'pwd' '{PH}'",
        f'pwd -> "{PH}"',
        f'pwd: use `{PH}`',
        f'passwd("{PH}")',
        f'pwd ("{PH}")',
        f'[pwd] "{PH}"',
        f'**pwd** "{PH}"',
        f'<pwd>"{PH}"</pwd>',
        f'login("admin", passwd, "{PH}")',
        'CMD ["pwd", "ignored argument 1"]',
        'exec.Command("passwd", "--expire deploy-user1")',
        'subprocess.run(["passwd", "-S alice2024 now"])',
        '| **pwd** | "Print working directory 1" |',
        "'pwd' 'print name of current directory 1'",
        '**pwd:** "print the working directory"',
        '"pwd" "print the working directory"',
        "'pwd' 'print name of current directory'",
        f'pwd -> "{PHRASE}"',
        f'pwd, "{PHRASE}"',
        f'pwd ("{PHRASE}")',
        f'**passwd:** `{PHRASE}`',
        f'the pwd for the box is "{PHRASE}"',
    ],
)
def test_a_quoted_value_with_a_blank_behind_marks_alone_is_not_read(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'Run `pwd` and then `{PW}` here.', PW),
        (f'passwd for the root account "{PW}"', PW),
        (f'the pwd for staging is `{PW}`', PW),
        (f'| pwd | staging | `{PW}` |', PW),
        (f'passwd for root `{PW}`', PW),
        (f'`pwd`, then `{PW}`', PW),
        (f'pwd and `ls` for db: {PW}', PW),
        (f'pwd `ls` `{PW}`', PW),
        (f'pwd `ls`: {PW}', PW),
        (f'pwd for prod «{PW}»', PW),
        (f'**pwd:** `{PW}`', PW),
        (f'*passwd:* `{PW}`', PW),
        (f'**pwd** `{PW}`', PW),
        (f'"pwd","{PW}"', PW),
        (f'props.put("pwd", "{PW}");', PW),
        (f"'passwd' => '{PW}',", PW),
        (f'pwd -> "{PW}"', PW),
        (f'pwd ("{PW}")', PW),
        (f'**pwd:** "{DUMMY}"', DUMMY),
        (f'the pwd, "{DUMMY}"', DUMMY),
        (f'pwd: use `{PW}`', PW),
        (f'pwd=x `{PW}`', PW),
        (f'pwd for the wifi "blue{NBSP}river{NBSP}stone"', f'blue{NBSP}river{NBSP}stone'),
    ],
    ids=[
        'code span some words after pwd',
        'quotes some words after passwd',
        'after a connector some words after',
        'in a later table cell',
        'code span after passwd and a word',
        'after a comma and a word',
        'short one-token value first, then a separator',
        'short one-token value right after, then another',
        'short value right after, then a separator',
        'guillemets some words after',
        'after emphasis with a colon',
        'after italics with a colon',
        'after emphasis',
        'after own quotes and a comma',
        'call argument',
        'hash rocket with a trailing comma',
        'after an arrow',
        'after a bracket',
        'dummy password after emphasis with a colon',
        'dummy password after a comma',
        'separator with a short value, then one token',
        'glued separator with a short value, then one token',
        'no-break spaces make one token',
    ],
)
def test_a_one_token_quoted_value_keeps_its_reading_wherever_it_stands(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'`pwd` `{PW}`', PW),
        (f'`pwd` `{PH}`', PH),
        (f'pwd `{PW}`', PW),
        (f'pwd  "{PH}"', PH),
        (f'pwd\t"{PH}"', PH),
        (f'PASSWD is `{PW}`', PW),
        (f'pwd is "{PH}"', PH),
        (f'pwd IS "{PH}"', PH),
        (f'the pwd set to "{PH}"', PH),
        (f'pwd это "{PH}"', PH),
        (f'`pwd` is `{PW}`', PW),
        (f'| pwd | `{PW}` |', PW),
        (f'| `pwd` | `{PW}` |', PW),
        (f'| pwd | "{PH}" |', PH),
        (f'pwd|"{PH}"', PH),
        (f'pwd “{PH}”', PH),
        (f"'passwd' => '{PH}'", PH),
        (f'passwd => "{PH}"', PH),
        (f'pwd => "{PH}"', PH),
        (f'"pwd" => "{PH}"', PH),
        (f'“passwd” => “{PH}”', PH),
        (f'passwd=>"{PH}"', PH),
        (f"'passwd'=>'{PH}'", PH),
        (f"array('user' => 'admin', 'passwd' => '{PH}')", PH),
    ],
    ids=[
        'after its own closing backtick',
        'phrase after its own closing backtick',
        'right after the bare word',
        'after two blanks',
        'after a tab',
        'after a connector in capitals',
        'after a connector',
        'after a connector written in capitals',
        'after a connector of two words',
        'after a Russian connector',
        'after its own backtick and a connector',
        'after one bar',
        'after its own code span and one bar',
        'phrase after one bar',
        'after a bar glued to the word',
        'typographic quotes right after',
        'hash rocket after its own quote',
        'hash rocket after the bare word',
        'hash rocket after the bare pwd',
        'hash rocket after its own double quote',
        'hash rocket after its own typographic quote',
        'hash rocket with no blanks',
        'hash rocket after its own quote with no blanks',
        'hash rocket in an array',
    ],
)
def test_a_quoted_value_right_after_a_command_form_keeps_its_reading(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'pwd: {PW}', PW),
        (f'pwd={PW}', PW),
        (f'pwd {PW}', PW),
        (f'pwd: "{PH}"', PH),
        (f'pwd — "{PH}"', PH),
        (f'pwd - `{PW}`', PW),
        (f'pwd for the db: "{PH}"', PH),
        (f"the pwd isn't set, use: {PW}", PW),
        (f"pwd for O'Brien's box: {PW}", PW),
        (f"the pwd for Bob's 'db' is: {PW}", PW),
        (f"pwd for O'Brien and Bob's box: {PW}", PW),
        (f'the pwd for x"y"z box: {PW}', PW),
        (f'the pwd for x"y z"w box: {PW}', PW),
        (f'pwd for the "db: {PW}', PW),
        (f'pwd <b title="blue river"> for db: {PW}', PW),
        (f'"pwd": "{PW}"', PW),
        (f'pwd = "{PW}"', PW),
        (f'pwd: `{PW}`', PW),
        (f'--pwd "{PW}"', PW),
        (f'pwd (prod): `{PW}`', PW),
        (f'**pwd**: "{PH}"', PH),
        (f'"pwd" : "{PH}"', PH),
        (f"$config['passwd'] = '{PH}';", PH),
        (f'`pwd`: `{PH}`', PH),
        (f'pwd := "{PH}"', PH),
        (f'{{"pwd": "{PH}"}}', PH),
        (f'pwd: "{PHRASE}"', PHRASE),
        (f'pwd = "{PHRASE}"', PHRASE),
        (f'pwd is "{PHRASE}"', PHRASE),
    ],
    ids=[
        'colon',
        'equals',
        'token right after',
        'quoted phrase after a colon',
        'quoted phrase after an em dash',
        'code span after a dash',
        'separator later in reach',
        'apostrophe inside a word, then a separator',
        'apostrophes inside a word, then a separator',
        'apostrophe, a short one-token value, then a separator',
        'glued quotes around a phrase, then a separator',
        'closed quote glued to letters, then a separator',
        'closed quote glued to letters around a phrase, then a separator',
        'quote that never closes, then a separator',
        'phrase inside a start tag, then a separator',
        'json member',
        'assignment with blanks',
        'code span after a colon',
        'option with a blank',
        'words in brackets, then a colon',
        'colon after emphasis',
        'colon after own quotes',
        'php array assignment',
        'colon after own code span',
        'walrus',
        'json object',
        'phrase after a colon',
        'phrase after an assignment',
        'phrase after a connector',
    ],
)
def test_a_value_after_a_separator_or_a_connector_keeps_its_reading(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password for staging is `{PH}`', [(PH, Kind.PASSWORD)]),
        (f'the token for prod `{PH}`', [(PH, Kind.TOKEN)]),
        (f'pwd for the api key `{PW}`', [(PW, Kind.API_KEY)]),
        (f'pwd and token "{PH}"', [(PH, Kind.TOKEN)]),
        (f'PassWd for root `{PW}`', [(PW, Kind.PASSWORD)]),
    ],
    ids=[
        'another naming word',
        'a naming word of another kind',
        'another naming word between',
        'another naming word reads the phrase with its kind',
        'mixed letter case',
    ],
)
def test_other_naming_words_read_as_before(text: str, expected: list[Finding]) -> None:
    assert found(text) == expected


def test_a_deployment_adds_a_command_form() -> None:
    words = NamingWords.builtin().merged(NamingWords(commands=['secret']))

    assert found(f'the secret for prod `{PH}`', words) == []
    assert found(f'secret `{PH}`', words) == [(PH, Kind.SECRET)]
    assert found(f'the secret for prod `{PW}`', words) == [(PW, Kind.SECRET)]


def test_naming_words_without_command_forms_read_a_phrase_some_words_after_every_word() -> None:
    builtin = NamingWords.builtin()
    words = NamingWords(kinds={'password': ['pwd'], 'secret': ['secret']}, connectors=builtin.connectors)

    assert found(f'the pwd for staging is `{PH}`', words) == [(PH, Kind.PASSWORD)]
    assert found(f'pwd for the wifi "{PH}"', words) == [(PH, Kind.PASSWORD)]
    assert found(f'the pwd for staging is `{PH}`') == []
    assert found(f'pwd for the wifi "{PH}"') == []
