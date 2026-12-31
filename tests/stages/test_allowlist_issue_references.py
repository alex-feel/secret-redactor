"""Tests of the allowlist's mark on a reference to an issue or pull request of another repository."""

import random
import string

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from secret_redactor.stages._harmless import ISSUE_REFERENCE
from tests.stages.allowlist_marks import marked

KIND = 'issue reference'
ACCOUNT_39 = 'a' * 38 + 'b'
ACCOUNT_40 = 'a' * 39 + 'b'
REPOSITORY_100 = 'r' * 100
REPOSITORY_101 = 'r' * 101
URL = 'https://github.com/acme/widgets/issues/7'


def references(text: str) -> list[str]:
    return [value for value, kind in marked(text) if kind == KIND]


def random_part(rng: random.Random, length: int) -> str:
    return ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(length))


MARKS = [
    # the reported form, with the bracket and the period a sentence puts around it
    ('(acme/relay-sdk#1482).', ['acme/relay-sdk#1482']),
    ('Fixed upstream (acme/relay-sdk#1482). Thanks!', ['acme/relay-sdk#1482']),
    ('See acme/runtime#118000.', ['acme/runtime#118000']),
    ('jdoe/sheets.js#26', ['jdoe/sheets.js#26']),
    ('acme-tools/parser#4039', ['acme-tools/parser#4039']),
    ('Closes acme/widgets#7, see also acme/gadgets#12.', ['acme/widgets#7', 'acme/gadgets#12']),
    ('Related: acme/widgets#7 and acme/gadgets#12.', ['acme/widgets#7', 'acme/gadgets#12']),
    ('Related: acme/widgets#7, acme/gadgets#12', ['acme/widgets#7', 'acme/gadgets#12']),
    # after a plain label
    ('Upstream issue: acme/widgets#7', ['acme/widgets#7']),
    ('The fix bundles: acme/widgets#7.', ['acme/widgets#7']),
    ('upstream: acme/widgets#7', ['acme/widgets#7']),
    ('{"upstream": "acme/widgets#7"}', ['acme/widgets#7']),
    # in quotes, backticks and brackets
    ('see `acme/widgets#7` first', ['acme/widgets#7']),
    ('the ticket "acme/widgets#7" is open', ['acme/widgets#7']),
    ("see 'acme/widgets#7' now", ['acme/widgets#7']),
    ('tracked in [acme/widgets#7]', ['acme/widgets#7']),
    ('see <acme/widgets#7> now', ['acme/widgets#7']),
    ('see {acme/widgets#7} now', ['acme/widgets#7']),
    ("acme/widgets#7's fix", ['acme/widgets#7']),
    # one unbalanced closer and one sentence mark, in either order
    ('see acme/widgets#7: done', ['acme/widgets#7']),
    ('see (fixed by acme/widgets#7).', ['acme/widgets#7']),
    ('(It is acme/widgets#7.)', ['acme/widgets#7']),
    ('- acme/widgets#7\n- acme/gadgets#12\n- acme/tools#3', ['acme/widgets#7', 'acme/gadgets#12', 'acme/tools#3']),
    ('Is it acme/widgets#7? Yes: acme/gadgets#12! Also acme/tools#3;', ['acme/widgets#7', 'acme/gadgets#12', 'acme/tools#3']),
    # Markdown links
    (f'[acme/widgets#7]({URL})', ['acme/widgets#7']),
    (f'Upstream: [acme/widgets#7]({URL})', ['acme/widgets#7']),
    ('[x](acme/widgets#7)', ['acme/widgets#7']),
    ('see https://example.com/a acme/widgets#7', ['acme/widgets#7']),
    # the bounds of the parts
    ('see octo_acme1/repo#3 now', ['octo_acme1/repo#3']),
    (f'see {ACCOUNT_39}/x#1 now', [f'{ACCOUNT_39}/x#1']),
    (f'see {ACCOUNT_39}_abcdefgh/x#1 now', [f'{ACCOUNT_39}_abcdefgh/x#1']),
    (f'see acme/{REPOSITORY_100}#1 now', [f'acme/{REPOSITORY_100}#1']),
    ('see acme/widgets#123456789012 now', ['acme/widgets#123456789012']),
    ('see acme--tools/x#1 now', ['acme--tools/x#1']),
    # tokens of the form that name no issue
    ('read docs/guide.md#42 first', ['docs/guide.md#42']),
    ('see 7fQx/pL2m#2024 here', ['7fQx/pL2m#2024']),
    ('log in as deploy/Winter#2024 today', ['deploy/Winter#2024']),
    ('Creds: deploy/Winter#2024', ['deploy/Winter#2024']),
    ('Логин: deploy/Winter#2024', ['deploy/Winter#2024']),
    # beside a bucket name, each with its own mark
    ('the key for the bucket acme/widgets#7', ['acme/widgets#7']),
    ('the key for the bucket ab3cdef7-metrics-backups (acme/widgets#7).', ['acme/widgets#7']),
    # a finding beside the reference
    ('see acme/widgets#7 Qz7RkP2mWx9 now', ['acme/widgets#7']),
    ('see Qz7RkP2mWx9 acme/widgets#7 now', ['acme/widgets#7']),
    # the copy of a value a rule reports carries the mark
    ('password: ops/vault#9981\nsee ops/vault#9981 later', ['ops/vault#9981']),
    # no mark: anything else before or after the form
    (URL, []),
    ('https://example.com/acme/widgets#7', []),
    ('see #123 and GH-26', []),
    ('see a/b/c#1 now', []),
    ('see @acme/widgets#7 now', []),
    ('see /acme/widgets#7 now', []),
    ('see #acme/widgets#7 now', []),
    ('see acme/widgets#7x now', []),
    ('see acme/widgets#7-x now', []),
    ('see acme/widgets@a5c3785', []),
    ('see group/sub/project#4 and !12', []),
    ('see acme/widgets#7,Qz7RkP2mWx9 now', []),
    ('see acme/widgets#7.,', []),
    ('see acme/widgets#7...', []),
    ('((acme/widgets#7))', []),
    ('see **acme/widgets#7** now', []),
    ('he wrote "fixed in acme/widgets#7."', []),
    ('sqlplus scott/Tiger#2024@orcl', []),
    # no mark: parts out of bounds
    (f'see {ACCOUNT_40}/x#1 now', []),
    (f'see acme/{REPOSITORY_101}#1 now', []),
    ('see -acme/x#1 and acme-/x#1 now', []),
    ('see octo_ab/x#1 and octo_abcdefghi/x#1 now', []),
    # no mark: a value glued to its name, under a name that names a secret, after a naming word
    ('ref=acme/widgets#7', []),
    ('creds=deploy/Winter#2024', []),
    ('key: acme/widgets#7', []),
    ('Issue key: acme/widgets#7', []),
    ('token: acme/widgets#7', []),
    ('the password acme/widgets#7 is old', []),
    ('token is ops/vault#9981', []),
    ('{"password": "ops/team#2024"}', []),
]


@pytest.mark.parametrize(('text', 'expected'), MARKS)
def test_the_issue_reference_marks_are_exactly_the_references_of_the_form(text: str, expected: list[str]) -> None:
    assert references(text) == expected


def test_a_relative_link_target_keeps_its_link_target_mark_beside_the_reference() -> None:
    assert sorted(marked('[x](acme/widgets#7)')) == [('acme/widgets#7', 'issue reference'), ('acme/widgets#7', 'link target')]


def test_the_label_of_a_link_is_a_reference_while_its_url_target_keeps_the_url_reading() -> None:
    assert sorted(marked(f'[acme/widgets#7]({URL})')) == [('acme/widgets#7', 'issue reference'), (URL, 'url part')]


@pytest.mark.parametrize(('account', 'repository'), [(30, 30), (18, 22)])
@pytest.mark.parametrize('form', ['see {} now', 'ref: {}', 'note: {}'])
def test_a_long_random_value_of_the_form_is_a_rule_finding_and_gets_no_mark(account: int, repository: int, form: str) -> None:
    rng = random.Random(account * 100 + repository)
    value = f'{random_part(rng, account)}/{random_part(rng, repository)}#2024'
    text = form.format(value)

    assert references(text) == []
    with Redactor(default_rules()) as rules:
        assert value not in rules.redact(text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password: ops/team#2024', 'password: [redacted password 1]'),
        ('pwd=ops/team#2024', 'pwd=[redacted password 1]'),
        ('DB_PASSWORD=ops/team#2024', 'DB_PASSWORD=[redacted password 1]'),
        ('Auth: deploy/Winter#2024', 'Auth: [redacted secret 1]'),
        ('user/pass: deploy/Winter#2024', 'user/pass: [redacted password 1]'),
        ('The shared secret is ops/vault#9981.', 'The shared secret is [redacted secret 1].'),
    ],
)
def test_a_value_a_name_or_a_naming_word_names_as_a_secret_gets_no_mark_and_stays_replaced(text: str, expected: str) -> None:
    assert references(text) == []
    with Redactor(default_rules()) as rules:
        assert rules.redact(text) == expected


@pytest.mark.parametrize(
    'value',
    [
        'a/b#1',
        'a-b/x#1',
        f'{ACCOUNT_39}/x#1',
        'octo_abc/x#1',
        'octo_abcdefgh/x#1',
        'acme/r#1',
        f'acme/{REPOSITORY_100}#1',
        'acme/a.b-c_d#12',
        'ACME/Widgets#7',
    ],
)
def test_the_shape_takes_its_parts_up_to_their_bounds(value: str) -> None:
    assert ISSUE_REFERENCE.fullmatch(value) is not None


@pytest.mark.parametrize(
    'value',
    [
        f'{ACCOUNT_40}/x#1',
        f'acme/{REPOSITORY_101}#1',
        'octo_ab/x#1',
        'octo_abcdefghi/x#1',
        '-acme/x#1',
        'acme-/x#1',
        'acme_/x#1',
        'acme/x#',
        'acme/#1',
        '/x#1',
        'acme/x#1a',
    ],
)
def test_the_shape_refuses_parts_beyond_their_bounds(value: str) -> None:
    assert ISSUE_REFERENCE.fullmatch(value) is None
