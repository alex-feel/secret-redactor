"""Tests of the allowlist's mark on a mail address of plain words and digits, and of the exclusions that cut it."""

import random
import time
from collections.abc import Callable

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import LonePasswords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from secret_redactor.stages._allowlist_regions import marked_addresses
from secret_redactor.stages._harmless import mail_addresses
from secret_redactor.stages._text import TextView
from tests.helpers import FakeStage
from tests.stages.address_values import ADDRESS
from tests.stages.address_values import CAPITAL_PLAIN
from tests.stages.address_values import DIGIT_LOGIN
from tests.stages.address_values import EMAIL
from tests.stages.address_values import LEAD
from tests.stages.address_values import OLDER_FORM
from tests.stages.address_values import OLDER_FORM_WITH_DIGIT
from tests.stages.address_values import PLAIN
from tests.stages.address_values import digits
from tests.stages.address_values import mixed_login
from tests.stages.address_values import noreply
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

NOREPLY = 'no reply address'
MAIL = 'mail address'
ADDRESS_KINDS = {NOREPLY, MAIL}
MEGABYTE = 1 << 20
TAGGED = f'mira.stone+orders{digits(3, 10)}@mail.example.org'
DATED = 'alice+20261222@example.com'
DIGIT_TAG = f'notify+{digits(1, 20)}@example.com'
LETTERS_THEN_DIGITS_TAG = f'svc+tok{digits(2, 24)}@example.com'


def address_marks(text: str, stage: Allowlist | None = None) -> list[tuple[str, str]]:
    marks = marked(text) if stage is None else marked(text, stage)
    return [(value, kind) for value, kind in marks if kind in ADDRESS_KINDS]


def unmarked(text: str, value: str, stage: Allowlist | None = None) -> bool:
    """Tell whether no character of any occurrence of a value in a text is marked.

    Returns:
        Whether every occurrence is left unmarked.
    """
    characters = marked_characters(text) if stage is None else marked_characters(text, stage)
    starts = [index for index in range(len(text)) if text.startswith(value, index)]
    assert starts, text
    return all(characters.isdisjoint(range(start, start + len(value))) for start in starts)


def lone(text: str) -> list[str]:
    return [text[span.start : span.end] for span in LonePasswords().detect(text)]


@pytest.mark.parametrize(
    ('text', 'address'),
    [
        ('Send replies to alice@example.com please.', 'alice@example.com'),
        (f'Reply to <{PLAIN}> for billing.', PLAIN),
        (f'From: Jane <{TAGGED}>', TAGGED),
        (f'Signed-off-by: {OLDER_FORM}', OLDER_FORM),
        (f'Signed-off-by: {OLDER_FORM_WITH_DIGIT}', OLDER_FORM_WITH_DIGIT[1:-1]),
        (f'Signed-off-by: x{noreply("jdoe")}', f'x{noreply("jdoe")}'),
        (f'NOTIFY_EMAIL={DATED}', DATED),
        (f'{{"author_email": "{PLAIN}"}}', PLAIN),
        (f'Body: author_email={PLAIN}', PLAIN),
        (f'"contact": "[team page](https://example.com/team) {PLAIN}"', PLAIN),
        (f'Contact:<{PLAIN}>', PLAIN),
        (f'write to {DIGIT_TAG}', DIGIT_TAG),
        (f'write to {LETTERS_THEN_DIGITS_TAG}', LETTERS_THEN_DIGITS_TAG),
        ('<Alice.Doe+Inbox7@example.com>', 'Alice.Doe+Inbox7@example.com'),
        ('see <alice@example.com today', 'alice@example.com'),
        ('see <<alice@example.com>>', 'alice@example.com'),
    ],
)
def test_a_plain_address_that_stands_apart_is_marked_as_a_mail_address(text: str, address: str) -> None:
    assert address_marks(text) == [(address, MAIL)]


@pytest.mark.parametrize(
    ('text', 'address'),
    [
        (f'Co-authored-by: Jane Doe <{ADDRESS}>', ADDRESS),
        (f'Co-authored-by: Jane Doe <{DIGIT_LOGIN}>', DIGIT_LOGIN),
        (f'Co-authored-by: Jane Doe <{noreply(mixed_login(3, 30))}>', noreply(mixed_login(3, 30))),
        (f'"author": "[profile](https://example.com/u/7) {ADDRESS}"', ADDRESS),
    ],
)
def test_an_account_no_reply_address_is_marked_with_its_own_kind(text: str, address: str) -> None:
    assert address_marks(text) == [(address, NOREPLY)]


def test_an_address_both_tests_accept_carries_one_kind_and_no_character_carries_two() -> None:
    text = f'Co-authored-by: Jane Doe <{ADDRESS}>\nCo-authored-by: Alice <alice@example.com>'
    spans = Allowlist().detect(text)
    kinds_at: dict[int, set[str]] = {}
    for span in spans:
        for offset in range(span.start, span.end):
            kinds_at.setdefault(offset, set()).add(span.kind)

    assert address_marks(text) == [(ADDRESS, NOREPLY), ('alice@example.com', MAIL)]
    assert all(len(kinds) == 1 for kinds in kinds_at.values())


def test_both_occurrences_of_a_mailto_link_are_marked_and_the_target_keeps_its_mark() -> None:
    text = f'[{PLAIN}](mailto:{PLAIN})'

    assert address_marks(text) == [(PLAIN, MAIL), (PLAIN, MAIL)]
    assert (f'mailto:{PLAIN}', 'link target') in marked(text)


@pytest.mark.parametrize(
    'text',
    [f'NOTIFY_EMAIL={PLAIN}', f'notify_email = "{PLAIN}"', f'notify_email: {PLAIN}', f'"notify_email": "{PLAIN}"'],
)
def test_a_plain_address_under_a_plain_name_is_marked(text: str) -> None:
    assert address_marks(text) == [(PLAIN, MAIL)]


@pytest.mark.parametrize(
    ('text', 'address'),
    [
        (f'password: {DATED}', DATED),
        (f'SMTP_PASSWORD={DATED}', DATED),
        ('{"password": "team42@example.com"}', 'team42@example.com'),
        (f'Body: password={PLAIN}', PLAIN),
        (f'SMTP_PASSWORD = "{PLAIN}"', PLAIN),
        (f'Contact:{PLAIN}', PLAIN),
        (f'GET /users/profile/{PLAIN} failed', PLAIN),
    ],
)
def test_a_plain_address_an_exclusion_cuts_or_the_scan_refuses_is_unmarked(text: str, address: str) -> None:
    assert unmarked(text, address)


def test_a_plain_address_in_a_list_glued_from_plain_parts_is_marked() -> None:
    assert address_marks(f'contact={PLAIN}&user=bob') == [(PLAIN, MAIL)]


@pytest.mark.parametrize(
    'text',
    [
        f'git clone https://{DATED}/team/app.git',
        'https://app.example.com/invite?email=alice%2B1@example.com&x=1',
    ],
)
def test_an_address_inside_a_url_holds_no_address_mark(text: str) -> None:
    assert address_marks(text) == []


def test_the_part_after_the_equals_sign_of_a_verp_list_address_is_marked() -> None:
    text = 'Return-Path: <list-bounces+jdoe=example.org@lists.example.net>'

    assert address_marks(text) == [('example.org@lists.example.net', MAIL)]


def test_the_allowlist_findings_pass_through_a_pipeline_and_cut_a_model_finding() -> None:
    text = f'Reply to <{PLAIN}> for billing.'
    model = FakeStage('model', values={PLAIN: 'secret'})

    with Redactor([veto(widen(model), by=Allowlist()), *default_rules()]) as redactor:
        assert redactor.redact(text) == text


def fewest_seconds(read: Callable[[], object]) -> float:
    """Return the fewest seconds of three calls, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read()
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_the_address_reader_finds_the_urls_by_lookup_in_time_close_to_the_scan_alone() -> None:
    line = 'see https://a.example.com/x and write to bob@b.example.com\n'
    count = MEGABYTE // len(line)
    text = line * count
    view = TextView(text)
    view.url_containing(0)

    assert len(marked_addresses(view)) == count
    assert fewest_seconds(lambda: marked_addresses(view)) <= 20 * fewest_seconds(lambda: list(mail_addresses(text)))


GLUED_FORMS = ('*{}', '={}', '~{}', '{}*', '{}=', '{}.,', '{}!!', '{};;', '{},x')


def places(value: str) -> list[str]:
    """Set a value alone beside an account: under an email line, under `Account:` and in a code span under a lead line.

    Returns:
        The three texts.
    """
    return [f'{EMAIL}\n{value}', f'Account:\n{value}', f'{LEAD}\n`{EMAIL}`\n`{value}`']


@pytest.mark.parametrize('form', GLUED_FORMS)
@pytest.mark.parametrize('place', range(3), ids=['email line', 'account word', 'code span'])
def test_an_address_inside_a_value_the_lone_password_rule_reports_is_unmarked(form: str, place: int) -> None:
    value = form.format(CAPITAL_PLAIN)
    text = places(value)[place]

    assert lone(text) == [value]
    assert unmarked(text, CAPITAL_PLAIN)


@pytest.mark.parametrize(
    'value', [CAPITAL_PLAIN, f'{CAPITAL_PLAIN}.', f'<{CAPITAL_PLAIN}>', f'"{CAPITAL_PLAIN}"', f'mailto:{CAPITAL_PLAIN}']
)
@pytest.mark.parametrize('place', range(3), ids=['email line', 'account word', 'code span'])
def test_an_address_the_lone_password_rule_leaves_beside_an_account_is_marked(value: str, place: int) -> None:
    text = places(value)[place]

    assert lone(text) == []
    assert (CAPITAL_PLAIN, MAIL) in address_marks(text)


SHORT_NOREPLY = '7+JDoe@a.noreply.example.com'


@pytest.mark.parametrize('value', [f'*{SHORT_NOREPLY}', f'{SHORT_NOREPLY}*'])
def test_a_short_no_reply_address_inside_a_value_the_lone_password_rule_reports_is_unmarked(value: str) -> None:
    text = f'{EMAIL}\n{value}'

    assert lone(text) == [value]
    assert unmarked(text, SHORT_NOREPLY)


def test_a_short_no_reply_address_alone_beside_an_account_is_marked() -> None:
    assert (SHORT_NOREPLY, NOREPLY) in address_marks(f'{EMAIL}\n{SHORT_NOREPLY}')


NUMBERED_HOST = 'Alice.Doe+Inbox7@10.0.0.1'


def test_a_plain_address_on_a_host_of_numbers_alone_beside_an_account_is_unmarked() -> None:
    text = f'{EMAIL}\n{NUMBERED_HOST}'

    assert lone(text) == [NUMBERED_HOST]
    assert unmarked(text, NUMBERED_HOST)


def test_a_plain_address_on_a_host_of_numbers_in_a_sentence_is_marked() -> None:
    assert address_marks(f'Write to {NUMBERED_HOST} today.') == [(NUMBERED_HOST, MAIL)]


def mixed_case_hex() -> str:
    """Make a hex id of 40 digits whose letters are written in both cases.

    Returns:
        The hex id.
    """
    rng = random.Random(40)
    value = synth.make_hex(rng, 40).lower()
    letters = [index for index, character in enumerate(value) if character.isalpha()]
    upper = set(letters[::2])
    written = ''.join(character.upper() if index in upper else character for index, character in enumerate(value))
    assert any(character.isupper() for character in written)
    assert any(character.islower() for character in written)
    return written


def test_a_hex_id_inside_a_value_the_lone_password_rule_reports_is_unmarked() -> None:
    hex_id = mixed_case_hex()
    text = f'{EMAIL}\n{hex_id}!'

    assert lone(text) == [f'{hex_id}!']
    assert unmarked(text, hex_id)


def test_a_hex_id_the_lone_password_rule_leaves_is_marked() -> None:
    hex_id = mixed_case_hex()

    assert (hex_id, 'hex id') in marked(f'{EMAIL}\n{hex_id}')
    assert (hex_id.lower(), 'hex id') in marked(f'{EMAIL}\n{hex_id.lower()}!')


def test_the_allowlist_reads_the_lone_passwords_with_its_own_naming_words() -> None:
    words = NamingWords.builtin().merged(NamingWords(pairs=['badge']))
    text = f'badge:\n*{CAPITAL_PLAIN}'

    assert unmarked(text, CAPITAL_PLAIN, Allowlist(naming_words=words))
    assert (CAPITAL_PLAIN, MAIL) in address_marks(text)


RUN_VALUE = 'K' + synth.random_string(random.Random(20261226), synth.ALNUM, 16) + '7'
"""A made-up secret of 18 letters and digits for a run of fields joined by `&`."""


def test_a_plain_address_field_cut_out_of_a_password_run_is_marked() -> None:
    text = f'user=bob&password={RUN_VALUE}&contact=bob@example.com'

    assert ('bob@example.com', MAIL) in marked(text)


def test_after_another_secret_name_the_naming_word_reading_keeps_the_address_unmarked() -> None:
    """A control: the value read after a naming word runs to the end of the run, on the base as with the cut."""
    text = f'user=bob&token={RUN_VALUE}&contact=bob@example.com'

    assert not [mark for mark in marked(text) if mark[0] == 'bob@example.com']
