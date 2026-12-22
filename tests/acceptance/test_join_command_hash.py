"""Acceptance tests of the CA certificate hash a cluster join command pins, through the default rules.

`kubeadm join` takes `--discovery-token-ca-cert-hash sha256:<64 hex digits>`, the hash of the public
key of the cluster's root certificate authority, which is no secret. The rules leave that hash as
written, and with no finding on it every copy of it elsewhere in the text too, while the bootstrap
token and the certificate key of the same command stay replaced. Every case also asserts that a second
call changes nothing. Every hex value, token and key is made up and built at run time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

HEX = ''.join('0123456789abcdef'[(i * 7 + 3) % 16] for i in range(64))
"""A made-up hex value of 64 digits that the entropy rule scores as random inside a longer token."""

LOW = 'ab12' * 16
"""A made-up hex value of 64 digits that the entropy rule does not score as random."""

KEY = HEX[::-1]
"""A second made-up hex value of 64 digits."""

TOKEN = 'abcdef' + '.' + '0123456789abcdef'
"""A made-up bootstrap token."""

WORD = 'hunter2' + 'xyz9'
"""A made-up password word."""

RANDOM = 'Zq8' + 'kW3nB7xR5tL2pV9m'
"""A made-up random value."""

OPT = '--discovery-token-ca-cert-hash'
"""The option whose value is the pinned hash."""

VALUE = 'sha256:' + HEX
"""The pinned hash."""

T1 = '[redacted token 1]'
"""The first token placeholder."""

JOIN = 'kubeadm join cp.example.com:6443 --token ' + TOKEN + ' '
"""A join command up to the option, with its bootstrap token."""

J1 = 'kubeadm join cp.example.com:6443 --token ' + T1 + ' '
"""The join command up to the option as the rules give it back."""

JN = 'kubeadm join cp.example.com:6443 '
"""A join command up to the option, without a bootstrap token."""


def redact(text: str) -> tuple[str, list[tuple[str, ...]]]:
    """Return a text redacted by the default rules with the stages of each finding, once a second call changed nothing."""
    redactor = Redactor(default_rules())
    redaction = redactor.redact_with_findings(text)
    assert redactor.redact(redaction.text) == redaction.text
    return redaction.text, [tuple(finding.stages) for finding in redaction.findings]


def vetoed(text: str) -> str:
    """Return a text redacted by a model that reports the hash, vetoed by the allowlist, once a second call changed nothing."""
    redactor = Redactor([veto(FakeStage('model', values={VALUE: 'token'}), by=Allowlist())])
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (JOIN + OPT + ' ' + VALUE, J1 + OPT + ' ' + VALUE),
        (JOIN + OPT + '=' + VALUE, J1 + OPT + '=' + VALUE),
        ('`' + JOIN + OPT + ' ' + VALUE + '`', '`' + J1 + OPT + ' ' + VALUE + '`'),
        ('Pass `' + OPT + ' ' + VALUE + '` to the command.', 'Pass `' + OPT + ' ' + VALUE + '` to the command.'),
        (JOIN + '\\\n    ' + OPT + ' ' + VALUE, J1 + '\\\n    ' + OPT + ' ' + VALUE),
        (JOIN + OPT + '\t' + VALUE, J1 + OPT + '\t' + VALUE),
        (JOIN + OPT + ' sha256:' + HEX.upper(), J1 + OPT + ' sha256:' + HEX.upper()),
        ('Run ' + JOIN + OPT + ' ' + VALUE + '.', 'Run ' + J1 + OPT + ' ' + VALUE + '.'),
        (JOIN + OPT + ' ' + VALUE + ', then wait', J1 + OPT + ' ' + VALUE + ', then wait'),
        ('Run it (' + JOIN + OPT + ' ' + VALUE + ') now', 'Run it (' + J1 + OPT + ' ' + VALUE + ') now'),
        (
            JOIN + OPT + ' ' + VALUE + ' ' + OPT + ' sha256:' + KEY,
            J1 + OPT + ' ' + VALUE + ' ' + OPT + ' sha256:' + KEY,
        ),
        (
            'kubeadm join --discovery-token ' + TOKEN + ' ' + OPT + ' ' + VALUE + ' cp.example.com:6443',
            'kubeadm join --discovery-token ' + T1 + ' ' + OPT + ' ' + VALUE + ' cp.example.com:6443',
        ),
        ('token: ' + OPT + '=' + VALUE, 'token: ' + OPT + '=' + VALUE),
    ],
)
def test_the_hash_comes_back_as_written_and_the_bootstrap_token_is_replaced(text: str, expected: str) -> None:
    assert redact(text)[0] == expected


def test_a_copy_of_the_hash_elsewhere_in_the_text_comes_back_too() -> None:
    text = JOIN + OPT + ' ' + VALUE + '\nThe pin is ' + HEX + ' on every node.'

    assert redact(text)[0] == J1 + OPT + ' ' + VALUE + '\nThe pin is ' + HEX + ' on every node.'


def test_another_finding_on_the_same_hex_is_copied_onto_the_hash() -> None:
    text = JN + OPT + ' ' + VALUE + '\nthe token is ' + HEX

    assert redact(text) == (JN + OPT + ' sha256:' + T1 + '\nthe token is ' + T1, [(), ('keywords',)])


def test_a_pair_word_before_the_equals_form_keeps_its_reading() -> None:
    assert redact('creds ' + OPT + '=' + VALUE)[0] == 'creds ' + OPT + '=sha256:[redacted password 1]'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (JN + '--certificate-key ' + KEY, JN + '--certificate-key [redacted secret 1]'),
        (OPT + ' sha256:' + HEX[:63], OPT + ' sha256:' + T1),
        (OPT + ' SHA256:' + HEX, OPT + ' SHA256:' + T1),
        (OPT + ' "' + VALUE + '"', OPT + ' "' + T1 + '"'),
        ('x' + OPT + ' ' + VALUE, 'x' + OPT + ' sha256:' + T1),
        ('--discovery-token-hash ' + VALUE, '--discovery-token-hash sha256:' + T1),
        (OPT + '=' + RANDOM, OPT + '=' + T1),
        (JN.rstrip() + chr(0xA0) + OPT + ' ' + VALUE, JN.rstrip() + chr(0xA0) + OPT + ' sha256:' + T1),
    ],
)
def test_every_other_value_stays_replaced(text: str, expected: str) -> None:
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (JN + OPT + ' sha256:' + LOW + ',sha256:' + LOW[::-1], (JN + OPT + ' sha256:' + T1, [('keywords',)])),
        (JN + OPT + ' sha256:' + LOW + '-node', (JN + OPT + ' sha256:' + T1, [('keywords',)])),
        (JN + OPT + ' sha256:' + LOW + ':' + WORD, (JN + OPT + ' sha256:' + T1, [('keywords',)])),
        (JN + OPT + ' ' + VALUE + ',sha256:' + KEY, (JN + OPT + ' sha256:' + T1, [('keywords', 'entropy')])),
        (JN + OPT + '=sha256:' + LOW + ',sha256:' + LOW[::-1], (JN + OPT + '=' + T1, [('key-values', 'keywords')])),
    ],
)
def test_a_token_that_goes_on_after_the_hash_keeps_its_reading(text: str, expected: tuple[str, list[tuple[str, ...]]]) -> None:
    """The hash must end its token to be left as written: a comma list or a glued tail is read as before."""
    assert redact(text) == expected


def test_more_marks_after_the_hash_than_a_sentence_puts_after_a_value() -> None:
    """The keyword and key-value rules leave the hash before any run of marks.

    The entropy rule still reads a token with more after the hash than one closer and one sentence
    mark, and reports it where the token scores as random.
    """
    assert redact(JN + OPT + ' sha256:' + LOW + '..') == (JN + OPT + ' sha256:' + LOW + '..', [])
    assert redact(JN + OPT + ' ' + VALUE + '..') == (JN + OPT + ' sha256:[redacted secret 1].', [('entropy',)])


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('JOIN_SECRET="' + JOIN + OPT + ' ' + VALUE + '"', ('JOIN_SECRET="' + T1 + '"', [('key-values', 'keywords')])),
        (
            'pwd="' + WORD + ' ' + OPT + ' ' + VALUE + '"',
            ('pwd="[redacted password 1]"', [('url-credentials', 'key-values', 'keywords')]),
        ),
        ('the secret is "' + WORD + ' ' + OPT + ' ' + VALUE + '"', ('the secret is "[redacted secret 1]"', [('keywords',)])),
    ],
)
def test_a_longer_value_that_holds_the_hash_is_replaced_whole(text: str, expected: tuple[str, list[tuple[str, ...]]]) -> None:
    """Only a value that is the hash itself is no value, and the placeholder of a longer value follows its own kind."""
    assert redact(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Use the token below: `' + JOIN + OPT + ' ' + VALUE + '`', 'Use the token below: `' + T1 + '`'),
        ('api_key: "' + WORD + ' ' + OPT + ' ' + VALUE + '"', 'api_key: "[redacted api key 1]"'),
    ],
)
def test_a_longer_value_after_a_naming_word_or_name_is_replaced_whole(text: str, expected: str) -> None:
    assert redact(text)[0] == expected


def test_the_allowlist_cuts_a_model_finding_on_the_hash_after_the_option_and_a_blank() -> None:
    assert vetoed(JOIN + OPT + ' ' + VALUE) == JOIN + OPT + ' ' + VALUE


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (JOIN + OPT + '=' + VALUE, JOIN + OPT + '=' + T1),
        ('JOIN_CMD="' + JOIN + OPT + ' ' + VALUE + '"', 'JOIN_CMD="' + JOIN + OPT + ' ' + T1 + '"'),
        (JN + OPT + ' ' + VALUE + ',sha256:' + KEY, JN + OPT + ' ' + T1 + ',sha256:' + KEY),
    ],
)
def test_a_model_finding_on_the_hash_stands_where_the_allowlist_marks_nothing(text: str, expected: str) -> None:
    """The allowlist leaves the value side of an assignment unmarked, and marks no hash that goes on in its token."""
    assert vetoed(text) == expected
