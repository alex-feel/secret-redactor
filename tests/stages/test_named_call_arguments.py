"""Tests of the test that tells a quoted call argument that names something from one that holds a value."""

import pytest

from secret_redactor.stages._assignments import CallArgument
from secret_redactor.stages._assignments import is_named_argument

VALUE = 'Kq7' + 'vR2' + 'mZ9'
"""A made-up value of letters and digits."""

PROMPT_CALLS = ('input', 'raw_input', 'getpass', 'askpass', 'prompt', 'question')

ENCODING_NAMES = (
    'ascii',
    'base64',
    'base64url',
    'binary',
    'hex',
    'latin1',
    'ucs-2',
    'ucs2',
    'utf-16le',
    'utf-8',
    'utf16le',
    'utf8',
    'md5',
    'sha1',
    'sha224',
    'sha256',
    'sha384',
    'sha512',
    'sha3_224',
    'sha3_256',
    'sha3_384',
    'sha3_512',
    'shake_128',
    'shake_256',
    'hs256',
    'hs384',
    'hs512',
    'rs256',
    'rs384',
    'rs512',
    'es256',
    'es384',
    'es512',
    'ps256',
    'ps384',
    'ps512',
)


def named(call: str, argument: str) -> bool:
    text = f'{call}("{argument}")'
    start = len(call) + 2
    return is_named_argument(text, CallArgument((0, len(text)), call, (start, start + len(argument))))


@pytest.mark.parametrize('call', [*PROMPT_CALLS, *(f'getpass.{call}' for call in PROMPT_CALLS), 'window.prompt'])
def test_the_prompt_of_a_call_that_asks_for_the_value_names_something(call: str) -> None:
    assert named(call, VALUE)


@pytest.mark.parametrize('call', ['st.text_input', 'simpledialog.askstring', 'Getpass', 'getpassword', 'encrypt'])
def test_the_argument_of_any_other_call_holds_a_value(call: str) -> None:
    assert not named(call, VALUE)


@pytest.mark.parametrize('argument', ['APP_SECRET_2', 'A_1', 'DB__PASS'])
def test_an_environment_variable_name_names_something(argument: str) -> None:
    assert named('os.environ.get', argument)


@pytest.mark.parametrize('argument', ['app_secret_2', 'APPSECRET', 'APP_SECRET_', '2APP_SECRET', '_APP_SECRET'])
def test_a_near_miss_of_an_environment_variable_name_holds_a_value(argument: str) -> None:
    assert not named('os.environ.get', argument)


@pytest.mark.parametrize('name', ENCODING_NAMES)
def test_an_encoding_or_algorithm_name_names_something_in_any_case(name: str) -> None:
    assert named('codecs.decode', name)
    assert named('codecs.decode', name.upper())


@pytest.mark.parametrize(
    'name',
    [
        'latin-1',
        'latin_1',
        'ISO-8859-1',
        'iso8859-1',
        'utf-16',
        'UTF-16BE',
        'utf_32',
        'US-ASCII',
        'windows-1252',
        'cp1252',
        'shift_jis',
        'SHA-1',
        'SHA-256',
        'sha-512',
        'SHA3-256',
        'shake-128',
        'HmacMD5',
        'HmacSHA1',
        'HmacSHA256',
        'HmacSHA3-512',
        'HMAC-SHA384',
        'hmac_sha224',
    ],
)
def test_a_codec_name_or_a_digest_or_mac_name_with_or_without_a_dash_or_an_underscore_names_something(
    name: str,
) -> None:
    assert named('codecs.decode', name)


@pytest.mark.parametrize('argument', ['sha3_385', 'utf-9', 'base65', 'HmacSHA257', 'iso-8859-99', 'hmac'])
def test_a_near_miss_of_an_encoding_name_holds_a_value(argument: str) -> None:
    assert not named('codecs.decode', argument)
