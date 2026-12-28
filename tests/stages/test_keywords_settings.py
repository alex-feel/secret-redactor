"""Tests of the settings of `Keywords`: the bounds of a value, of a written form and of a field name, the naming words
and the placeholder form.
"""

import random
from typing import cast

import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords

VALUE = synth.make_password(random.Random(31), 14, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')
"""A generated password with no sentence mark or bracket, so it is found whole in every form."""


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


def test_min_length_is_a_setting() -> None:
    assert found('password: abc1234') == []
    assert found('password: abc1234', Keywords(min_length=7)) == [('abc1234', Kind.PASSWORD)]


def test_out_of_range_settings_are_configuration_errors() -> None:
    with pytest.raises(ConfigurationError, match='max_gap'):
        Keywords(max_gap=-1)
    with pytest.raises(ConfigurationError, match='min_length'):
        Keywords(min_length=0)
    assert found(f'password:`{VALUE}`', Keywords(max_gap=0)) == [(VALUE, Kind.PASSWORD)]
    assert found(f'password :`{VALUE}`', Keywords(max_gap=0)) == []
    with pytest.raises(ConfigurationError, match='max_form_length must be at least 0'):
        Keywords(max_form_length=-1)
    with pytest.raises(ConfigurationError, match='min_label_words must be at least 1'):
        Keywords(min_label_words=0)
    with pytest.raises(ConfigurationError, match='max_label_words must be at least min_label_words'):
        Keywords(max_label_words=1)


FIELD_VALUE = 'K' + synth.random_string(random.Random(20261226), synth.ALNUM, 16) + '7'
"""A made-up secret of 18 letters and digits for a run of fields joined by `&`."""


def test_the_letters_of_a_field_name_that_can_be_cut_are_a_setting() -> None:
    stage = Keywords(min_field_name_letters=3)

    assert Keywords().min_field_name_letters == 2
    assert stage.min_field_name_letters == 3
    assert found(f'username=bob&token={FIELD_VALUE}&scope=read') == [(FIELD_VALUE, Kind.TOKEN)]
    assert found(f'username=bob&token={FIELD_VALUE}&sc=read', stage) == [(f'{FIELD_VALUE}&sc=read', Kind.TOKEN)]


@pytest.mark.parametrize('value', [0, -1, True, 2.0, '2', None])
def test_a_field_name_letter_count_that_is_no_integer_of_one_or_more_is_refused(value: object) -> None:
    with pytest.raises(ConfigurationError, match='min_field_name_letters must be an integer of 1 or more'):
        Keywords(min_field_name_letters=cast('int', value))


def test_the_written_form_bounds_are_settings() -> None:
    template = 'key "{tenant}:{orderId}:lock"'
    label = 'password: "Enter new password"'

    assert found(template) == []
    assert found(template, Keywords(max_form_length=20)) == [('{tenant}:{orderId}:lock', Kind.SECRET)]
    assert found(template, Keywords(max_form_length=0)) == [('{tenant}:{orderId}:lock', Kind.SECRET)]
    assert found(label) == []
    assert found(label, Keywords(max_label_words=2)) == [('Enter new password', Kind.PASSWORD)]
    assert found(label, Keywords(min_label_words=3, max_label_words=3)) == []
    assert found(label, Keywords(min_label_words=4, max_label_words=4)) == [('Enter new password', Kind.PASSWORD)]
    assert found('password: "Reset password"', Keywords(min_label_words=1)) == []


def test_the_form_bound_settles_a_store_location() -> None:
    text = 'secret path: secret/data/app/token'

    assert found(text) == []
    assert found(text, Keywords(max_form_length=21)) == []
    assert found(text, Keywords(max_form_length=20)) == [('secret/data/app/token', Kind.SECRET)]


def test_the_form_bound_leaves_a_claim_pair_on() -> None:
    off = Keywords(max_form_length=0)

    assert found('token: secret/data/app', off) == [('secret/data/app', Kind.TOKEN)]
    assert found('token: role=admin-readers', off) == []


def test_naming_words_are_a_setting() -> None:
    words = NamingWords(kinds={'password': ['kennwort']}, pairs=['zugang'], connectors=['ist'])
    stage = Keywords(naming_words=words)

    assert found(f'das Kennwort ist {VALUE}', stage) == [(VALUE, Kind.PASSWORD)]
    assert found(f'zugang admin:{VALUE}', stage) == [(VALUE, Kind.PASSWORD)]
    assert found(f'password: {VALUE}', stage) == []


def test_empty_naming_words_find_nothing() -> None:
    assert found(f'password: {VALUE} creds admin:{VALUE}', Keywords(naming_words=NamingWords())) == []


def test_the_stage_recognizes_its_own_placeholder_form() -> None:
    stage = Keywords(placeholder=PlaceholderFormat('<<{kind}#{n}>>'))

    assert found(f'password <<password#1>> {VALUE}', stage) == []
    assert found(f'password [redacted password 1]: {VALUE}', stage) == [(VALUE, Kind.PASSWORD)]
    assert found(f'password [redacted password 1]: {VALUE}') == []
    assert found('password `[redacted password 1]`', stage) == [('[redacted password 1]', Kind.PASSWORD)]
