"""A sentence tail after a value read after a separator or under a setting name.

A period, a closing `»` whose opening `«` stands before the value on its line, or one of each is
the sentence tail of such a value. The value-shape test judges whether the value is inert without
it, so a stand-in such as `<password>` at the end of a quoted request stays as written. When the
line goes on after the tail, the finding ends before it and the sentence keeps its period; at the
end of a line or of the text the tail stays in the finding. A value assigned with `=` keeps its
tail and is judged with it, and the readings of running text keep their own one-character strip.
The widening of a model finding stops at the same tail and never cuts what the model reported.
"""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages import russian

P = ''.join(['Kq7', 'vR2', 'mZ9', 'xW4', 'tL'])
"""A made-up password with no period, comma, semicolon or guillemet in it."""
PD = ''.join(['Hq4', 'nT8', 'bV3', 'kY6']) + '.'
"""A made-up password whose own last character is a period."""
BARE = ''.join(['Xy7', 'pQ2', 'wR9', 'zLm'])
ANGLE = '<' + BARE + '>'
DOLLAR_SHORT = '$' + ''.join(['Xy7', 'pQ2', 'wR9', 'z'])
DOLLAR = '$' + BARE
PH = '[redacted password 1]'
AK = '[redacted api key 1]'
EN = 'Reply with exactly this: '
RU = 'Ответь дословно: '
FORWARD = f'Перешли {russian.IT} коллеге.'
"""A Russian sentence that follows a password on the same line."""

RULES = Redactor(default_rules())


def redact(text: str) -> tuple[str, list[str]]:
    """Redact a text with the default rules and check that a second pass changes nothing.

    Returns:
        The redacted text and the text of each finding.
    """
    redaction = RULES.redact_with_findings(text)
    assert RULES.redact(redaction.text) == redaction.text
    return redaction.text, [text[finding.start : finding.end] for finding in redaction.findings]


@pytest.mark.parametrize(
    ('text', 'expected', 'found'),
    [
        (f'The new mail password is {P}. Please rotate it.', f'The new mail password is {PH}. Please rotate it.', [P]),
        (f'Пароль от тестового сервера: {P}. {FORWARD}', f'Пароль от тестового сервера: {PH}. {FORWARD}', [P]),
        (f'The new mail password: {P}. Please rotate it.', f'The new mail password: {PH}. Please rotate it.', [P]),
        (f'password - {P}. next', f'password - {PH}. next', [P]),
        ('Пароль от архива: Sunshine. Спасибо', f'Пароль от архива: {PH}. Спасибо', ['Sunshine']),
        ('password: Sunshine. Thanks', f'password: {PH}. Thanks', ['Sunshine']),
        (f'«password: {P}». next', f'«password: {PH}». next', [P]),
        (f'«password: {P}» next', f'«password: {PH}» next', [P]),
        (f'api_key: «{P}». next', f'api_key: {AK}. next', None),
    ],
)
def test_a_sentence_tail_before_more_words_on_the_line_stays_outside_the_placeholder(
    text: str, expected: str, found: list[str] | None
) -> None:
    redacted, findings = redact(text)

    assert redacted == expected
    assert found is None or findings == found


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password: {PD} next', f'password: {PH}. next'),
        (f'password: {PD}\tnext', f'password: {PH}.\tnext'),
    ],
)
def test_a_secret_whose_own_last_character_is_a_period_shows_it_when_the_line_goes_on(text: str, expected: str) -> None:
    redacted, findings = redact(text)

    assert redacted == expected
    assert findings == [PD[:-1]]


@pytest.mark.parametrize(
    'text',
    [
        EN + '«New password: <password>».',
        RU + '«Пароль: <пароль>».',
        EN + '«New password: <password>». Thanks',
        RU + '«Пароль: <пароль>». Спасибо',
        EN + '«New password: <password>» and nothing else.',
        EN + '«New password: <password>»',
        RU + '«Пароль: <пароль>» спасибо',
        EN + '«New password: <password>.»',
        'Reply briefly: New password: <password>.',
        RU + 'Пароль: <пароль>. Спасибо',
        'password: changeme.',
        'password: $DB_PASSWORD.',
        'password: os.environ[NAME]. next',
        f'password: {DOLLAR}.',
        f'New password: {ANGLE}.',
    ],
)
def test_an_inert_value_with_a_sentence_tail_stays_as_written(text: str) -> None:
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ('text', 'expected', 'found'),
    [
        (f'password: {P}.', f'password: {PH}', [P + '.']),
        (f'password: {P}.\nnext', f'password: {PH}\nnext', [P + '.']),
        (f'password: {PD}\r\nnext', f'password: {PH}\r\nnext', [PD]),
        (f'password: {PD}   \nnext', f'password: {PH}   \nnext', [PD]),
        (f'«password: {P}».', f'«password: {PH}', [P + '».']),
        (f'«password: {P}»', f'«password: {PH}', [P + '»']),
        (f'the password: {PD}', f'the password: {PH}', [PD]),
        (f'password: {P}.   ', f'password: {PH}   ', [P + '.']),
    ],
)
def test_a_sentence_tail_at_the_end_of_a_line_or_of_the_text_stays_in_the_finding(
    text: str, expected: str, found: list[str]
) -> None:
    assert redact(text) == (expected, found)


@pytest.mark.parametrize(
    ('text', 'expected', 'found'),
    [
        (f'DB_PASSWORD={P}. next', f'DB_PASSWORD={PH} next', [P + '.']),
        (
            f'I put db_password = {PD} into settings.toml, see the ticket',
            f'I put db_password = {PH} into settings.toml, see the ticket',
            [PD],
        ),
        (f'DB_PASSWORD={PD} next', f'DB_PASSWORD={PH} next', [PD]),
        (f'DB_PASSWORD:={P}. next', f'DB_PASSWORD:={PH} next', [P + '.']),
        (f'DB_PASSWORD={ANGLE}.', f'DB_PASSWORD={PH}', [ANGLE + '.']),
        (f'password = {ANGLE}.', f'password = {PH}', [ANGLE + '.']),
        (f'DB_PASSWORD={DOLLAR}. next', f'DB_PASSWORD={PH} next', [DOLLAR + '.']),
        (f'db_password = {DOLLAR}. next', f'db_password = {PH} next', [DOLLAR + '.']),
        ('DB_PASSWORD=os.environ[NAME]. next', f'DB_PASSWORD={PH} next', ['os.environ[NAME].']),
    ],
)
def test_a_value_assigned_with_equals_keeps_its_sentence_tail(text: str, expected: str, found: list[str]) -> None:
    assert redact(text) == (expected, found)


def test_a_value_after_an_equals_sign_under_a_naming_word_keeps_its_sentence_tail() -> None:
    text = f'пароль = {P}. Дальше'

    redaction = RULES.redact_with_findings(text)

    assert RULES.redact(redaction.text) == redaction.text
    assert redaction.text == f'пароль = {PH} Дальше'
    found = [(text[finding.start : finding.end], finding.stages) for finding in redaction.findings]
    assert found == [(P + '.', ('keywords',))]


@pytest.mark.parametrize(
    ('text', 'expected', 'found'),
    [
        ('Пароль: <пароль>» спасибо', f'Пароль: {PH} спасибо', ['<пароль>»']),
        (f'password: {P}» next', f'password: {PH} next', [P + '»']),
        (f'«x» password: {P}» next', f'«x» password: {PH} next', [P + '»']),
        (f'«note\npassword: {P}» next', f'«note\npassword: {PH} next', [P + '»']),
        (f'api_key: «{P}»', f'api_key: {AK}', None),
        (f'api_key: «{P}».', f'api_key: {AK}', None),
        (f'password: {P}! then log in', f'password: {PH} then log in', [P + '!']),
        (f'password: {P}) then', f'password: {PH} then', [P + ')']),
        (f'password: {P}, then', f'password: {PH} then', [P + ',']),
        (f'password: {P}; then', f'password: {PH} then', [P + ';']),
        (f'DB (prod) password: {P}) next', f'DB (prod) password: {PH} next', [P + ')']),
        (f'[ref] api_key: {P}] next', f'[ref] api_key: {AK} next', [P + ']']),
        (f'(password: {P})', f'(password: {PH}', [P + ')']),
        ('DB_PASS: "changeme."', f'DB_PASS: "{PH}"', ['changeme.']),
    ],
)
def test_a_mark_or_closer_that_is_no_sentence_tail_stays_in_the_finding(
    text: str, expected: str, found: list[str] | None
) -> None:
    redacted, findings = redact(text)

    assert redacted == expected
    assert found is None or findings == found


@pytest.mark.parametrize(
    ('text', 'expected', 'found'),
    [
        ('sets showpassword: false.', f'sets showpassword: {PH}', ['false.']),
        ('sets showpassword: false. then restarts', f'sets showpassword: {PH} then restarts', ['false.']),
        ('token: ${NAME}.', 'token: [redacted token 1]', None),
        ('password: example.', f'password: {PH}', None),
        (f'«password: {P[:7]}». next', f'«password: {PH} next', [P[:7] + '».']),
    ],
)
def test_a_sentence_tail_stays_in_the_value_when_the_rest_is_shorter_than_min_length(
    text: str, expected: str, found: list[str] | None
) -> None:
    redacted, findings = redact(text)

    assert redacted == expected
    assert found is None or findings == found


@pytest.mark.parametrize(
    ('text', 'expected', 'found'),
    [
        (f'Send «the password {ANGLE}» now', f'Send «the password {PH} now', [ANGLE + '»']),
        (f'Reply «the password {DOLLAR_SHORT}» ok', f'Reply «the password {PH} ok', [DOLLAR_SHORT + '»']),
        (f'Reply «login admin:{DOLLAR}» ok', f'Reply «login admin:{PH} ok', [DOLLAR + '»']),
    ],
)
def test_the_token_after_a_naming_word_and_the_pair_value_keep_their_own_strip(
    text: str, expected: str, found: list[str]
) -> None:
    assert redact(text) == (expected, found)


@pytest.mark.parametrize(
    ('text', 'flagged', 'found'),
    [
        (f'see {BARE}. next', BARE, BARE),
        (f'see {BARE}.', BARE, BARE + '.'),
        (f'see {BARE}. next', BARE + '.', BARE + '.'),
        (f'id={BARE}. next', 'pQ2w', BARE + '.'),
        (f'Reply: «key {BARE}». next', BARE, BARE),
        (f'Reply: «key {BARE}».', BARE, BARE + '».'),
        (f'[ref] key {BARE}] next', BARE, BARE + ']'),
        (f'x = {BARE}. next', BARE, BARE),
        (f'see {BARE}.\nnext', BARE, BARE + '.'),
    ],
)
def test_the_widening_of_a_model_finding_stops_at_a_sentence_tail_before_more_words(
    text: str, flagged: str, found: str
) -> None:
    model = FakeStage('model', values={flagged: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [found]


@pytest.mark.model
@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'The new mail password is {P}. Please rotate it.', f'The new mail password is {PH}. Please rotate it.'),
        (f'Пароль от тестового сервера: {P}. {FORWARD}', f'Пароль от тестового сервера: {PH}. {FORWARD}'),
        ('Пароль от архива: Sunshine. Спасибо', f'Пароль от архива: {PH}. Спасибо'),
        ('sets showpassword: false.', f'sets showpassword: {PH}'),
        ('token: ${NAME}.', 'token: [redacted token 1]'),
        ('password: example.', f'password: {PH}'),
        (f'password: {P}! then log in', f'password: {PH} then log in'),
        (f'password: {P}) then', f'password: {PH} then'),
        (f'password: {P}, then', f'password: {PH} then'),
        (f'password: {P}; then', f'password: {PH} then'),
        (f'DB (prod) password: {P}) next', f'DB (prod) password: {PH} next'),
        (f'[ref] api_key: {P}] next', f'[ref] api_key: {AK} next'),
        (f'(password: {P})', f'(password: {PH}'),
        (f'Send «the password {ANGLE}» now', f'Send «the password {PH} now'),
        (f'Reply «the password {DOLLAR_SHORT}» ok', f'Reply «the password {PH} ok'),
    ],
)
def test_the_default_pipeline_keeps_a_sentence_tail_before_more_words_outside_the_placeholder(
    model_dir: Path, text: str, expected: str
) -> None:
    with Redactor.default(model_dir) as redactor:
        assert redactor.redact(text) == expected


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    [
        EN + '«New password: <password>».',
        RU + '«Пароль: <пароль>».',
        EN + '«New password: <password>». Thanks',
        RU + '«Пароль: <пароль>». Спасибо',
        EN + '«New password: <password>» and nothing else.',
        EN + '«New password: <password>»',
        RU + '«Пароль: <пароль>» спасибо',
        EN + '«New password: <password>.»',
        'Reply briefly: New password: <password>.',
        RU + 'Пароль: <пароль>. Спасибо',
        'password: changeme.',
        'password: $DB_PASSWORD.',
    ],
)
def test_the_default_pipeline_leaves_a_stand_in_with_a_sentence_tail_as_written(model_dir: Path, text: str) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()


@pytest.mark.model
@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'The new mail password: {P}. Please rotate it.', P),
        (f'New password: {ANGLE}.', BARE),
    ],
)
def test_the_default_pipeline_still_replaces_a_value_before_a_sentence_tail(model_dir: Path, text: str, value: str) -> None:
    with Redactor.default(model_dir) as redactor:
        assert value not in redactor.redact(text)
