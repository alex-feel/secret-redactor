"""Tests of what the allowlist marks in a quoted argument of a call assigned to a name."""

import pytest

from tests.stages.allowlist_marks import ALLOWLIST
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

HEX32 = hex_value(11, 32)
HEX40 = hex_value(12, 40)
HEX64 = hex_value(13, 64)
ZEROS = '0' * 32
PLACEHOLDER = '[redacted secret 1]'
UUID_ARGUMENT = '-'.join(hex_value(14, 32)[low:high] for low, high in ((0, 8), (8, 12), (12, 16), (16, 20), (20, 32)))


def unmarked(text: str, value: str) -> bool:
    start = text.index(value)
    return marked_characters(text).isdisjoint(range(start, start + len(value)))


@pytest.mark.parametrize('value', [HEX32, HEX40, HEX64])
@pytest.mark.parametrize(
    'form',
    [
        'password = encrypt("{v}")',
        'secret = base64.b64decode("{v}")',
        'token = repo.commit("{v}")',
        'DB_PASSWORD: encrypt("{v}")',
        'password=encrypt("{v}")',
        'secret = os.environ.get("API_SECRET", "{v}")',
        'secret = jwt.encode(payload, "{v}", algorithm="HS256")',
        'secret = bytes.fromhex(b"{v}")',
        'password = encrypt(`{v}`)',
        'secret = codecs.decode("{v}", "utf8")',
        'DB_PASSWORD = f("{v}")',
        'token = fetch(build= "{v}")',
        'password = encrypt("{v}.',
        'password = encrypt("{v})',
        'password = getpass("{v}")',
    ],
)
def test_a_hex_argument_of_a_call_under_a_secret_name_is_not_marked(form: str, value: str) -> None:
    text = form.format(v=value)

    assert unmarked(text, value)


def test_a_hex_argument_in_capitals_is_not_marked() -> None:
    value = HEX40.upper()
    text = f'password = encrypt("{value}")'

    assert unmarked(text, value)


@pytest.mark.parametrize(
    'form',
    [
        'commit = fetch("{v}")',
        'value = encrypt("{v}")',
        '"password = encrypt(\'{v}\')"',
        'password = encrypt(\n"{v}")',
        'password = encrypt("x", ' + PLACEHOLDER + ', "{v}")',
        'password = os.getenv("X") or "{v}"',
        'headers.set("Authorization", "{v}")',
        'token = Digest::SHA256.hexdigest("{v}")',
        'password = encrypt("{v}' + PLACEHOLDER + '")',
    ],
)
def test_a_hex_argument_the_rule_does_not_reach_stays_a_hex_id(form: str) -> None:
    text = form.format(v=HEX32)

    assert (HEX32, 'hex id') in marked(text)


def test_filler_passed_as_an_argument_keeps_its_hex_id_mark() -> None:
    assert (ZEROS, 'hex id') in marked(f'password = encrypt("{ZEROS}")')


def test_a_uuid_argument_the_rule_reports_is_unmarked() -> None:
    text = f'password = encrypt("{UUID_ARGUMENT}")'

    assert unmarked(text, UUID_ARGUMENT)


@pytest.mark.parametrize('form', ['commit = fetch("{v}")', 'password = getpass("{v}")'])
def test_a_uuid_argument_the_rule_does_not_report_stays_a_uuid(form: str) -> None:
    assert (UUID_ARGUMENT, 'uuid') in marked(form.format(v=UUID_ARGUMENT))


@pytest.mark.parametrize('keyword', ['build="{v}"', 'build = "{v}"'])
def test_a_keyword_argument_keeps_the_reading_of_its_own_assignment(keyword: str) -> None:
    url = f'https://ci.example.com/builds/{HEX40}'
    text = f'token = fetch({keyword.format(v=HEX40)})\n{url}'
    marks = marked(text)

    assert not unmarked(text, HEX40)
    assert marks.count((HEX40, 'hex id')) == 1
    assert (url, 'url part') in marks


def test_a_lone_copy_of_an_unmarked_argument_stays_a_hex_id() -> None:
    text = f'password = encrypt("{HEX32}")\n{HEX32}'
    copy = text.rindex(HEX32)

    assert any((span.start, span.end, span.kind) == (copy, copy + len(HEX32), 'hex id') for span in ALLOWLIST.detect(text))


def test_an_id_shown_only_as_such_an_argument_frees_no_plain_assignment() -> None:
    text = f'commit={HEX40}\npassword = encrypt("{HEX40}")'

    assert marked(text) == []


def test_an_id_shown_standing_alone_still_frees_a_plain_assignment() -> None:
    text = f'commit={HEX40}\nsee {HEX40}'

    assert marked(text) == [(HEX40, 'hex id'), (HEX40, 'hex id')]
