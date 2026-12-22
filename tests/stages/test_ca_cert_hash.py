"""Tests of the CA certificate hash a `kubeadm join` command pins, which the named-value readings drop.

The hash `sha256:` and 64 hex digits after `--discovery-token-ca-cert-hash`, written with `=` or blanks
at the start of a token and ending its token, is the hash of a public key: `Keywords` and `KeyValues`
report no value that lies wholly inside it, and the allowlist marks it as a digest in the blank form.
Every other value of the same command, a token that goes on after the hash and a longer value that holds
it are read as before. Every hex value, token and key is made up and built at run time.
"""

import time
from collections.abc import Callable
from collections.abc import Sequence

import pytest

from secret_redactor._types import Span
from secret_redactor.stages import Allowlist
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages._harmless import pinned_hash_values

HEX = ''.join('0123456789abcdef'[(i * 7 + 3) % 16] for i in range(64))
"""A made-up hex value of 64 digits that the entropy rule scores as random inside a longer token."""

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

JOIN = 'kubeadm join cp.example.com:6443 --token ' + TOKEN + ' '
"""A join command up to the option, with its bootstrap token."""


def found(stage: Keywords | KeyValues | Allowlist, text: str) -> list[tuple[str, str]]:
    """Return the text and the kind of each span a stage reports."""
    return [(text[span.start : span.end], span.kind) for span in stage.detect(text)]


def hash_span(text: str, after: str = '') -> list[tuple[int, int]]:
    """Return the interval of the one hash of a text, with the characters after it that the interval holds."""
    start = text.index('sha256:')
    return [(start, start + len(VALUE) + len(after))]


@pytest.mark.parametrize(
    ('text', 'after'),
    [
        (OPT + ' ' + VALUE, ''),
        (OPT + '  ' + VALUE, ''),
        (OPT + '\t' + VALUE, ''),
        (OPT + '=' + VALUE, ''),
        (OPT + ' sha256:' + HEX.upper(), ''),
        ('kubeadm join \\\n' + OPT + ' ' + VALUE, ''),
        (OPT + ' ' + VALUE + '\nnext', ''),
        (OPT + ' ' + VALUE + ' \\', ''),
        ('`' + OPT + ' ' + VALUE + '`', '`'),
        ('"' + OPT + ' ' + VALUE + '"', '"'),
        ("'" + OPT + ' ' + VALUE + "'", "'"),
        (OPT + ' ' + VALUE + '.', '.'),
        (OPT + ' ' + VALUE + ', then', ','),
        (OPT + ' ' + VALUE + ': done', ':'),
        (OPT + ' ' + VALUE + ';', ';'),
        (OPT + ' ' + VALUE + '!?', '!?'),
        (OPT + ' ' + VALUE + ')]}', ')]}'),
        (OPT + ' ' + VALUE + ').', ').'),
    ],
)
def test_the_hash_after_the_option_is_pinned_with_the_marks_after_it(text: str, after: str) -> None:
    assert pinned_hash_values(text) == hash_span(text, after)


def test_each_occurrence_of_the_option_pins_its_own_hash() -> None:
    text = OPT + ' ' + VALUE + ' ' + OPT + ' sha256:' + KEY

    assert pinned_hash_values(text) == [
        (text.index(VALUE), text.index(VALUE) + len(VALUE)),
        (text.rindex('sha256:'), len(text)),
    ]


@pytest.mark.parametrize(
    'text',
    [
        OPT + ' sha256:' + HEX[:63],
        OPT + ' ' + VALUE + 'a',
        OPT + ' ' + VALUE + 'g',
        OPT + ' ' + VALUE + '-node',
        OPT + ' ' + VALUE + ',sha256:' + KEY,
        OPT + ' ' + VALUE + ':' + WORD,
        OPT + ' ' + VALUE + '.' + WORD,
        OPT + ' ' + VALUE + '-',
        OPT + ' ' + VALUE + '/',
        OPT + ' ' + VALUE + chr(0xE9),
        OPT + ' ' + VALUE + chr(0xA0) + 'x',
        OPT + ' SHA256:' + HEX,
        OPT + ' sha512:' + HEX + KEY,
        OPT + ' "' + VALUE + '"',
        'x' + OPT + ' ' + VALUE,
        '(' + OPT + ' ' + VALUE,
        '**' + OPT + '** ' + VALUE,
        'ARGS=' + OPT + ' ' + VALUE,
        '--discovery-token-hash ' + VALUE,
        '-' + OPT + ' ' + VALUE,
        OPT.upper() + ' ' + VALUE,
        OPT + '\n' + VALUE,
        OPT + ':' + VALUE,
        OPT + '= ' + VALUE,
        OPT + ' =' + VALUE,
        'join' + chr(0xA0) + OPT + ' ' + VALUE,
        OPT + chr(0xA0) + VALUE,
    ],
)
def test_no_hash_is_pinned_outside_the_option_and_its_exact_value(text: str) -> None:
    assert pinned_hash_values(text) == []


@pytest.mark.parametrize(
    'text',
    [
        JOIN + OPT + ' ' + VALUE,
        JOIN + OPT + '=' + VALUE,
        '`' + JOIN + OPT + ' ' + VALUE + '`',
        JOIN + '\\\n    ' + OPT + ' ' + VALUE,
        JOIN + OPT + ' ' + VALUE + '.',
    ],
)
def test_keywords_report_the_bootstrap_token_alone_in_a_join_command(text: str) -> None:
    assert found(Keywords(), text) == [(TOKEN, 'token')]


@pytest.mark.parametrize('text', ['the password ' + OPT + ' ' + VALUE, 'token: ' + OPT + '=' + VALUE])
def test_keywords_read_no_hash_after_a_naming_word_before_the_option(text: str) -> None:
    assert found(Keywords(), text) == []


def test_keywords_report_a_quoted_value_that_holds_the_hash_alone_under_its_own_kind() -> None:
    text = 'the secret is "' + WORD + ' ' + OPT + ' ' + VALUE + '"'

    assert found(Keywords(), text) == [(WORD + ' ' + OPT + ' ' + VALUE, 'secret')]


def test_keywords_keep_the_pair_reading_of_the_equals_form() -> None:
    assert found(Keywords(), 'creds ' + OPT + '=' + VALUE) == [(HEX, 'password')]


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        (OPT + ' ' + VALUE + ',sha256:' + KEY, HEX + ',sha256:' + KEY, 'token'),
        (OPT + ' ' + VALUE + '-node', HEX + '-node', 'token'),
        ('--certificate-key ' + KEY, KEY, 'secret'),
        ('--discovery-token-hash ' + VALUE, HEX, 'token'),
        (OPT + ' sha256:' + HEX[:63], HEX[:63], 'token'),
    ],
)
def test_keywords_read_every_other_value_as_before(text: str, value: str, kind: str) -> None:
    assert found(Keywords(), text) == [(value, kind)]


def test_key_values_report_nothing_on_the_equals_form() -> None:
    assert found(KeyValues(), OPT + '=' + VALUE) == []


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        (OPT + '=' + VALUE + ',sha256:' + KEY, VALUE + ',sha256:' + KEY, 'token'),
        ('JOIN_SECRET="' + JOIN + OPT + ' ' + VALUE + '"', JOIN + OPT + ' ' + VALUE, 'secret'),
        ('--token=' + TOKEN + ' ' + OPT + ' ' + VALUE, TOKEN, 'token'),
        ('--set image.token-digest=' + VALUE, VALUE, 'token'),
        (OPT + '=' + RANDOM, RANDOM, 'token'),
    ],
)
def test_key_values_read_every_other_value_as_before(text: str, value: str, kind: str) -> None:
    assert found(KeyValues(), text) == [(value, kind)]


def test_the_allowlist_marks_the_whole_hash_after_the_option_and_a_blank() -> None:
    assert found(Allowlist(), JOIN + OPT + ' ' + VALUE) == [(VALUE, 'digest')]


def test_the_allowlist_leaves_the_value_side_of_an_assignment_unmarked() -> None:
    assert found(Allowlist(), JOIN + OPT + '=' + VALUE) == [(OPT + '=', 'digest')]
    assert found(Allowlist(), 'JOIN_CMD="' + JOIN + OPT + ' ' + VALUE + '"') == []


def fewest_seconds(detect: Callable[[str], Sequence[Span]], text: str) -> tuple[float, int]:
    """Return the fewest seconds of three readings of a text, so a pause does not count, and the count of spans."""
    timings = []
    count = 0
    for _ in range(3):
        started = time.perf_counter()
        count = len(detect(text))
        timings.append(time.perf_counter() - started)
    return min(timings), count


@pytest.mark.parametrize(
    ('stage', 'separator'),
    [(Keywords(), ' '), (KeyValues(), '=')],
    ids=['keywords', 'key-values'],
)
def test_many_pinned_hashes_are_read_in_linear_time(stage: Keywords | KeyValues, separator: str) -> None:
    pinned = '\n'.join([OPT + separator + VALUE] * 20_000)
    neighbor = '\n'.join(['--discovery-token-hash' + separator + VALUE] * 20_000)

    pinned_seconds, pinned_count = fewest_seconds(stage.detect, pinned)
    neighbor_seconds, _ = fewest_seconds(stage.detect, neighbor)

    assert pinned_count == 0
    assert pinned_seconds <= 4 * neighbor_seconds
