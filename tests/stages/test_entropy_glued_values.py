"""Tests of the entropy rule's reading of a value glued from plain parts by structural marks."""

import base64
import random

import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages._entropy_shapes import GluedBounds
from secret_redactor.stages._entropy_shapes import glued_from_plain_parts
from tests.stages.allowlist_marks import marked

SEED = 20261224
"""The fixed seed of every generated value in these tests."""

MARKS = '!#$%&()*+,;<=>?[]^{|}~'
"""The single characters that are structural marks."""
SEPARATORS = ['_', '-', '.', '/', '\\', ':', '@']
"""The characters that join the pieces of a part and are no marks."""

GLUED_CALL = 'buffer.clientQueue(invoice.gadget).statusSession(4032)'
LEFT_LINES = [
    GLUED_CALL,
    'gateway.sessionManager(requestContext,accountRegistry).refreshTokens(4032)',
    '<section><article><header>Summary42</header></article></section>',
    'retries=3&timeout=30&region=westeurope&mode=standard42',
    'search%20results%2Fpage%3Dsecond%26order%3Dnewest42',
    '<!--section:checkoutFlow,variant:experimentB42-->',
    r'PATH=C:\Python312\Scripts;C:\Python312;C:\Windows\System32',
]
"""Code, markup and lists glued from plain parts, each reported on a plain line without the glued reading."""


def base64_value() -> str:
    """Make a base64 value of 44 characters that holds `+` and `/` and ends in `==`.

    Returns:
        The value.
    """
    rng = random.Random(SEED)
    while True:
        value = base64.b64encode(rng.randbytes(31)).decode()
        if '+' in value and '/' in value and value.endswith('=='):
            return value


def crypt_hash() -> str:
    """Make a SHA-512 crypt hash of a random salt and a random hash body.

    Returns:
        The hash.
    """
    rng = random.Random(SEED + 1)
    alphabet = synth.ALNUM + './'
    return '$6$' + synth.random_string(rng, alphabet, 16) + '$' + synth.random_string(rng, alphabet, 86)


def symbol_password() -> str:
    """Make a generated password of 36 letters, digits and symbols.

    Returns:
        The password.
    """
    return synth.make_password(random.Random(SEED + 2), 36)


KEPT_LINES = [
    'libexample.so(_ZN7example6Worker3runEv+0x1a2b)[0x7f3a2b1c]',
    'client.connectTimeout(0x7fff2a3b).retryPolicy(attempts3)',
    base64_value(),
    crypt_hash(),
    symbol_password(),
    '<payments/billing-api-7d9f8c6b5d-x2k4p>',
]
"""Values with a part that is no name, or whose letters stand outside words, each reported whole."""


def glued(value: str, bounds: GluedBounds | None = None) -> bool:
    return glued_from_plain_parts(value, 0, len(value), bounds or GluedBounds())


def found(text: str, stage: Entropy | None = None) -> list[str]:
    spans = (stage or Entropy()).detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


@pytest.mark.parametrize('mark', list(MARKS))
def test_each_structural_mark_makes_a_value_of_plain_parts_glued(mark: str) -> None:
    assert glued(f'Alphabet{mark}Bravo9')


@pytest.mark.parametrize('separator', SEPARATORS)
def test_a_separator_alone_is_no_mark(separator: str) -> None:
    assert not glued(f'Alphabet{separator}Bravo9')


@pytest.mark.parametrize('escape', ['%2F', r'\u0020', r'\x20'])
def test_an_escape_reads_as_one_mark(escape: str) -> None:
    assert glued(f'Alphabet{escape}Bravo9')


def test_a_percent_sign_without_two_hexadecimal_digits_is_a_mark_of_its_own() -> None:
    assert glued('Alphabet%Bravo9')
    assert glued('Alphabet%zzBravo9')


def test_a_value_without_a_mark_or_of_marks_only_is_not_glued() -> None:
    assert not glued('AlphabetBravo9CharlieDelta')
    assert not glued('(((,,,)))')


def test_empty_parts_are_left_out() -> None:
    assert glued('((Abcd1,,Efgh2))')


def test_a_part_with_a_digit_before_a_letter_is_no_name() -> None:
    assert not glued('Alpha(2fast,Bravo)')
    assert glued('Alpha(deadbeef01,Bravo)')


def test_the_worded_share_at_its_bound_and_just_under() -> None:
    assert glued('Abcdefghi,x12345')
    assert not glued('Abcdefgh,x12345')
    assert glued('Abcdefghi,x')
    assert glued(','.join(['Abcdefghi', 'x'] * 7))


def test_the_mean_part_length_at_its_bound_and_just_under() -> None:
    assert glued('Abcd1,Efgh2,Ijkl3')
    assert not glued('Abcd1,Efgh2,Ijk3')


def test_a_value_without_a_letter_is_not_glued() -> None:
    assert not glued('(12345,67890,13579)')
    assert not glued('(12345,67890,13579)', GluedBounds(0, 1))


def test_letters_outside_ascii_count_against_the_worded_share() -> None:
    assert not glued('Ärgerlich(Übermaß,Größe)')


def test_the_letters_of_an_escape_count() -> None:
    assert glued(r'Alpha\u0020Bravo')
    assert not glued(r'Alpha\u0020Bravo', GluedBounds(0.95, 5))


def test_the_two_numbers_of_the_bounds_move_each_bound() -> None:
    assert glued('Abcdefgh,x', GluedBounds(0, 1))
    assert not glued('Abcdefgh,x', GluedBounds(0, 5))


def test_the_settings_have_the_approved_defaults() -> None:
    stage = Entropy()

    assert stage.glued_min_worded_share == 0.9
    assert stage.glued_min_mean_part_length == 5


@pytest.mark.parametrize('share', [-0.01, 1.01, float('nan')])
def test_a_worded_share_outside_zero_to_one_is_refused(share: float) -> None:
    with pytest.raises(ConfigurationError, match='glued_min_worded_share'):
        Entropy(glued_min_worded_share=share)


def test_a_mean_part_length_below_one_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='glued_min_mean_part_length'):
        Entropy(glued_min_mean_part_length=0)


def test_the_edges_of_the_settings_are_accepted() -> None:
    assert Entropy(glued_min_worded_share=0).glued_min_worded_share == 0
    assert Entropy(glued_min_worded_share=1).glued_min_worded_share == 1
    assert Entropy(glued_min_mean_part_length=1).glued_min_mean_part_length == 1


def test_a_changed_setting_reaches_the_reading() -> None:
    value = f'{GLUED_CALL}.x'
    text = f'see {value} now'

    assert found(text) == []
    assert found(text, Entropy(glued_min_worded_share=1.0)) == [value]
    assert found(text, Entropy(glued_min_mean_part_length=40)) == [value]


@pytest.mark.parametrize('line', LEFT_LINES)
def test_code_markup_and_lists_glued_from_plain_parts_give_no_finding(line: str) -> None:
    assert found(f'see {line} now') == []


@pytest.mark.parametrize('value', KEPT_LINES)
def test_a_value_with_a_part_that_is_no_name_keeps_its_finding(value: str) -> None:
    assert found(f'see {value} now') == [value]


def test_an_inner_class_name_is_left_when_its_parts_are_names_and_kept_with_a_digit_before_a_letter() -> None:
    kept = 'io.northwind.codec.Http2FrameCodec$Builder7'

    assert found('The handler io.northwind.codec.FrameCodecFactory$Builder7 failed') == []
    assert found(f'The handler {kept} failed') == [kept]


def test_a_short_run_of_tags_gives_no_finding_as_before() -> None:
    assert found('see <ul><li><a><b><i>item42</i></b></a></li></ul> now') == []


def test_an_assignment_of_digits_and_marks_alone_is_scored_whole() -> None:
    value = '12345(67890)[24680]{13579}<11223>;44556!77889#99001'

    assert found(f'see NAME={value} now') == [f'NAME={value}']
    assert found(f'see NAME={value} now', Entropy(glued_min_worded_share=0)) == [f'NAME={value}']
    assert found(f'see RETRY_WINDOWS={value} now') == []


def test_the_value_is_judged_without_the_punctuation_a_sentence_puts_after_it() -> None:
    random_part = synth.random_string(random.Random(SEED + 3), synth.ALNUM, 24)

    assert found(f'see ({GLUED_CALL}). next') == []
    assert found(f'see (buffer.clientQueue({random_part}).statusSession(4032)). next') == [
        f'buffer.clientQueue({random_part}).statusSession(4032))'
    ]


def test_the_value_before_a_link_target_of_plain_parts_is_replaced_whole_and_stays_on_a_second_pass() -> None:
    redactor = Redactor([Entropy()])
    head = synth.random_string(random.Random(SEED + 5), synth.ALNUM, 48)
    text = f'{head}_DB_PASSWORD=amWXX<aWOJy2pN=](notes.md#version-2-stable-channel-build)'

    once = redactor.redact(text)

    assert once == f'{head}_DB_PASSWORD=[redacted secret 1]'
    assert redactor.redact(once) == once


def address_marks(text: str) -> list[tuple[str, str]]:
    return [(value, kind) for value, kind in marked(text) if kind in {'mail address', 'no reply address'}]


def test_an_address_glued_to_brackets_with_plain_parts_is_marked() -> None:
    mail = 'support+billing-issue-4821@help.example.com'
    noreply = '48211937+jdoe-dev@users.noreply.example.com'

    assert address_marks(f'see {{{mail}}} now') == [(mail, 'mail address')]
    assert address_marks(f'see {{{noreply}}} now') == [(noreply, 'no reply address')]


def test_an_address_glued_to_a_part_that_is_no_name_stays_reported_and_unmarked() -> None:
    text = 'see <48211937+jdoe-dev@users.noreply.example.com>-x2k4p now'

    assert found(text) == ['<48211937+jdoe-dev@users.noreply.example.com>-x2k4p']
    assert address_marks(text) == []
