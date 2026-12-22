"""Tests of what the shared value-shape test reads as a name: a word, a word before code marks, an underscored name."""

import pytest

from secret_redactor.stages._name_values import is_name
from secret_redactor.stages._name_values import is_word

PASSPHRASES = ('correct-' + 'horse-battery-staple,', 'river.' + 'stone.cloud;', 'tiger_' + 'lily_moon;')
"""Made-up passphrases of words joined by a mark, before a code mark."""

WORDS = ('app', 'svc-orders', 'админ', 'settings.SECRET_KEY')
"""Values that `is_word` accepts."""

NAMES = (
    'settings.SECRET_KEY,',
    'process.env.TOKEN;',
    'os.environ.TOKEN)',
    'settings.SECRET_KEY,;',
    'settings.SECRET_KEY)]},',
    'settings.SECRET_KEY]',
    'settings.SECRET_KEY}',
    'my-' + 'secret,',
    *PASSPHRASES,
    'приложение.ключ_api,',
    'a.b,',
    'self._token',
    '_password',
    '__API_KEY__',
    'self.__api_key',
    'self._password;',
    'self.__password,',
    '_sunflower_',
    'x__',
    '_a-b_',
    'self._my-token',
    '__init__,',
    '_maple' + '_leaf_;',
    'my-dog' + '-spot;',
    'a__b',
    '_a.b',
    'self._token)',
    '__API_KEY__,;',
    '_приватный',
)
"""Values that pass the shape test without the name clause and that it reads as names."""

NO_NAMES = (
    'sunflowers,',
    'admin,',
    'string;',
    'settings.SECRET_KEY,x',
    'settings.SECRET_KEY(',
    'settings.SECRET_KEY([',
    '(self._token)',
    'settings.SECRET_KEY.',
    'settings.SECRET_KEY:',
    'settings.SECRET_KEY!',
    'settings.SECRET_KEY>',
    'self._token.',
    'settings.SECRET_KEY",',
    ',;)',
    ')',
    'settings..KEY,',
    '.settings,',
    'settings.,',
    '-settings,',
    'user_token_1,',
    '_token123',
    '_x1_',
    'Optional[str],',
    '__',
    '_',
    'self._',
    'a.._b',
    '._x',
    'a_-b',
    'self._token,x',
)
"""Values the name clause does not read as names."""


def name(value: str) -> bool:
    """Return the verdict on the whole text, after asserting the same verdict on the value inside a longer text."""
    text = f'a._{value}_.b'
    start = len('a._')
    inside = is_name(text, start, start + len(value))
    assert is_name(value, 0, len(value)) is inside, value
    return inside


@pytest.mark.parametrize('value', WORDS)
def test_is_word_accepts_letters_joined_by_single_marks(value: str) -> None:
    assert is_word(value, 0, len(value))


@pytest.mark.parametrize('value', ['user_token_1', 'a..b', '-a', 'a-'])
def test_is_word_rejects_a_digit_a_doubled_mark_or_a_mark_at_an_end(value: str) -> None:
    assert not is_word(value, 0, len(value))


@pytest.mark.parametrize('value', NAMES + WORDS)
def test_a_name_is_read_as_one(value: str) -> None:
    assert name(value)


@pytest.mark.parametrize('value', NO_NAMES)
def test_a_value_that_is_no_name_is_not_read_as_one(value: str) -> None:
    assert not name(value)


@pytest.mark.parametrize('mark', [',', ';', ')', ']', '}'])
def test_each_of_the_five_code_marks_is_set_aside_after_a_name(mark: str) -> None:
    assert name('settings.SECRET_KEY' + mark)
    assert not name('sunflowers' + mark)


@pytest.mark.parametrize('tail', [',;', ')]},'])
def test_a_run_of_code_marks_of_any_length_is_set_aside(tail: str) -> None:
    assert name('process.env.TOKEN' + tail)


@pytest.mark.parametrize('mark', ['.', ':', '!', '>', '(', '"', "'", '?'])
def test_every_other_mark_at_the_end_keeps_the_value(mark: str) -> None:
    assert not name('settings.SECRET_KEY' + mark)
    assert not name('settings.SECRET_KEY,' + mark)


def test_a_mark_after_the_tail_keeps_the_value() -> None:
    assert not name('settings.SECRET_KEY.,' + 'x')
    assert not name('settings.SECRET_KEY),.')


@pytest.mark.parametrize('core', ['config.auth', 'api_key', 'svc-orders'])
def test_a_core_that_holds_a_dot_an_underscore_or_a_hyphen_is_a_name_before_a_code_mark(core: str) -> None:
    assert name(core + ',')


def test_a_core_that_holds_no_mark_stays_a_value_before_a_code_mark() -> None:
    assert not name('sunflowers,')
    assert not name('Sunflowers;')
    assert name('sunflowers')


def test_a_core_in_letters_outside_ascii_is_a_name_before_a_code_mark() -> None:
    assert name('приложение.ключ,')
    assert not name('приложение,')


def test_a_digit_in_the_core_keeps_the_value() -> None:
    assert not name('user_token_1,')
    assert not name('self._token_1,')
    assert not name('_token123')


@pytest.mark.parametrize('value', ['_password', 'self._token', '_a.b'])
def test_a_leading_underscore_is_set_aside(value: str) -> None:
    assert name(value)


@pytest.mark.parametrize('value', ['password_', 'self.token_', 'a_.b'])
def test_a_trailing_underscore_is_set_aside(value: str) -> None:
    assert name(value)


@pytest.mark.parametrize('value', ['a__b', 'self.a__b', 'a__b.c__d'])
def test_a_doubled_underscore_is_cut_to_one(value: str) -> None:
    assert name(value)


@pytest.mark.parametrize('value', ['__API_KEY__', 'self.__api_key', '_a._b_.c__'])
def test_underscores_at_both_ends_and_across_dots_are_read_part_by_part(value: str) -> None:
    assert name(value)


@pytest.mark.parametrize('value', ['self._password;', 'self.__password,', '_word_;', '__API_KEY__,;'])
def test_an_underscored_name_before_code_marks_is_a_name(value: str) -> None:
    assert name(value)


@pytest.mark.parametrize('value', ['self._', 'a.._b', '._x', '__', '_', 'a_-b', '_x1_'])
def test_an_underscored_value_with_an_empty_part_a_digit_or_a_mark_beside_another_is_no_name(value: str) -> None:
    assert not name(value)
