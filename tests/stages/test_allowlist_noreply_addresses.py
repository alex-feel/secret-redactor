"""Tests of the allowlist's mark on an account no-reply address, and of the exclusions that cut it."""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.address_values import ADDRESS
from tests.stages.address_values import DIGIT_LOGIN
from tests.stages.address_values import OLDER_FORM
from tests.stages.address_values import noreply
from tests.stages.address_values import reply_keys
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

NOREPLY = 'no reply address'
MAIL = 'mail address'
ADDRESS_KINDS = {NOREPLY, MAIL}
VALUE = 'Xk9' + synth.random_string(random.Random(11), synth.ALNUM, 17)


def address_marks(text: str) -> list[tuple[str, str]]:
    return [(value, kind) for value, kind in marked(text) if kind in ADDRESS_KINDS]


def unmarked(text: str, value: str) -> bool:
    """Tell whether no character of any occurrence of a value in a text is marked.

    Returns:
        Whether every occurrence is left unmarked.
    """
    characters = marked_characters(text)
    starts = [index for index in range(len(text)) if text.startswith(value, index)]
    assert starts, text
    return all(characters.isdisjoint(range(start, start + len(value))) for start in starts)


@pytest.mark.parametrize(
    'text',
    [
        f'Co-authored-by: Jane Doe <{ADDRESS}>',
        f'Co-authored-by: Jane Doe <{DIGIT_LOGIN}>',
        f'<{ADDRESS}>',
        f'Send replies to {ADDRESS} please.',
        f'GIT_AUTHOR_EMAIL={ADDRESS}',
        f'author_email = "{ADDRESS}"',
        f'author_email: {ADDRESS}',
        f'{{"author_email": "{ADDRESS}"}}',
        f'Body: author_email={ADDRESS}',
        f'note: https://app.example.com/x {ADDRESS}',
        f'note: [docs](docs/setup.md) {ADDRESS}',
        f'password: {VALUE} {ADDRESS}',
        f'SMTP_PASSWORD={VALUE} {ADDRESS}',
        f'Contact:<{ADDRESS}>',
        f'Contact: {ADDRESS}',
        f'[redacted password 1] Co-authored-by: Jane Doe <{ADDRESS}>',
        f'[redacted password 1]<{ADDRESS}>',
    ],
)
def test_an_address_that_stands_apart_is_marked_alone(text: str) -> None:
    address = DIGIT_LOGIN if DIGIT_LOGIN in text else ADDRESS

    assert address_marks(text) == [(address, NOREPLY)]


def test_a_bot_account_no_reply_address_of_a_co_author_line_is_marked_alone() -> None:
    bot_address = noreply('deploy-helper[bot]')

    assert address_marks(f'Co-authored-by: deploy-helper[bot] <{bot_address}>') == [(bot_address, NOREPLY)]


def test_both_occurrences_of_a_mailto_link_are_marked_and_the_target_keeps_its_mark() -> None:
    text = f'[{ADDRESS}](mailto:{ADDRESS})'
    marks = marked(text)

    assert address_marks(text) == [(ADDRESS, NOREPLY), (ADDRESS, NOREPLY)]
    assert (f'mailto:{ADDRESS}', 'link target') in marks


@pytest.mark.parametrize(
    'text',
    [
        f'password: {ADDRESS}',
        f'SMTP_PASSWORD={ADDRESS}',
        f'token = "{ADDRESS}"',
        f'{{"password": "{ADDRESS}"}}',
        f'Body: password={ADDRESS}',
        f'postgresql://db.example.com:5432/orders;user={ADDRESS}',
        f'Contact:{ADDRESS}',
        f'Mailto:{ADDRESS}',
        f'GET /users/profile/{ADDRESS} failed',
    ],
)
def test_an_address_an_exclusion_cuts_or_the_scan_refuses_is_unmarked(text: str) -> None:
    assert unmarked(text, ADDRESS)


@pytest.mark.parametrize('text', [f'<<{ADDRESS}>>', f'<{ADDRESS} today', f'<{ADDRESS}>-x', f'{{{ADDRESS}}}'])
def test_an_address_glued_to_marks_and_plain_parts_is_marked(text: str) -> None:
    assert address_marks(text) == [(ADDRESS, NOREPLY)]


def test_the_userinfo_of_a_clone_url_is_no_address_and_stays_unmarked() -> None:
    text = f'git clone https://{ADDRESS}/team/app.git'

    assert address_marks(text) == []
    assert unmarked(text, ADDRESS.split('@')[0])


def test_an_address_in_a_url_query_is_left_to_the_url_reading() -> None:
    url = f'https://app.example.com/invite?email={ADDRESS}&x=1'

    assert marked(url) == [(url, 'url part')]


@pytest.mark.parametrize('line', reply_keys())
def test_a_reply_key_is_unmarked(line: str) -> None:
    assert address_marks(line) == []


def test_a_plain_address_and_the_older_form_are_marked_as_mail_addresses() -> None:
    assert address_marks('write to alice@example.com today') == [('alice@example.com', MAIL)]
    assert address_marks(f'Signed-off-by: {OLDER_FORM}') == [(OLDER_FORM, MAIL)]


def test_a_letter_glued_before_the_id_is_marked_with_the_address_as_a_mail_address() -> None:
    assert address_marks(f'Signed-off-by: x{ADDRESS}') == [(f'x{ADDRESS}', MAIL)]


def test_the_allowlist_findings_pass_through_a_pipeline_and_cut_a_model_finding() -> None:
    text = f'Co-authored-by: Jane Doe <{ADDRESS}>'
    model = FakeStage('model', values={ADDRESS: 'secret'})

    with Redactor([veto(widen(model), by=Allowlist()), *default_rules()]) as redactor:
        assert redactor.redact(text) == text
