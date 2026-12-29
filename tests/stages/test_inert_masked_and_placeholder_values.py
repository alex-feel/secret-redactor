"""Tests of the partly masked values and the placeholder names the inert-value test takes for no secret."""

import random
import time

import pytest

from benchmark import synth
from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import is_filler

is_inert = DEFAULT_INERT_VALUES.is_inert

SEED = 20261222


def generated_value(length: int = 16) -> str:
    return synth.random_string(random.Random(SEED), synth.ALNUM, length)


@pytest.mark.parametrize(
    'value',
    [
        'abcd****wxyz',
        '****1234',
        'abcd***',
        'Kq7***vT9pLm2',
        'abc***123',
        'abcdefgh****',
        '****abcdefgh',
        'ab***cd***ef',
        'ghp_****',
        'Пароль***',
        'ab' + '*' * 33,
        'abcdefgh1' + 'x' * 8,
        'x' * 8 + '1abcdefgh',
        'ab12XXXXXXXXXXXX',
        'ab12xxxxxxxx',
        '2024xxxxxxxx',
        'xxxxxxxx1234',
        '7f3a...xxxx',
        'ab12-xxxx',
        'xxxx-xxxx-1234',
        'qwerty1_xxxx',
        '_xxxx',
        'xxxx_',
        'xxxx.',
        'sk-xxxxxxxx',
        'ab-XxXx',
        'ab-xxxx-cd',
        '12345678xxxxxxxx12345678',
        'xxxx+abc',
        'ab=xxxx',
    ],
)
def test_partly_masked_values_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '***Kq7vT9pLm2',
        'abcdefghi****',
        '****abcdefghi',
        'P@ss***',
        'abc***!x',
        'ab**cd',
        'a.b/c=d+e:f***',
        'abcdefghi1' + 'x' * 8,
        'x' * 8 + '1abcdefghi',
        'ab12xxxxxxx',
        'xxxxxxx1234',
        'ab12-xxx',
        'xxx-ab12',
        'abcdefghi-xxxx',
        'xxxx-abcdefghi',
        'ab-xxxxcd',
        'abxxxx-12',
        'xxxx1234',
        'abxxxxxxxxx',
        'xxxxxxxxab',
        'Maxxxx2024',
        'sexxxy69',
        'xxxjohn123',
        'Zx8xxxxQ2mW9pL0kR7tY',
        'Zx8/xxxx1mW9pL0kR7tY',
        'яб' + 'x' * 8,
        '1' + 'x' * 8 + 'я',
        'xxxx-xxxx-xxxx-xxxx',
    ],
)
def test_values_near_the_masked_forms_are_not_inert(value: str) -> None:
    assert not is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'your_api_key_123',
        'example123',
        'sample-token-01',
        'YOUR_TOKEN_2',
        'dummy1',
        'placeholder_2',
        'my_dummy_value_9',
        'api_key_example1',
        'example2024',
        'example1',
        'Sample-123',
        '1_example',
        'example1x',
        'example1.',
        generated_value() + '_example1',
        chr(0x17F) + 'ample1',
    ],
)
def test_placeholder_names_with_a_digit_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'examples',
        'fakeness',
        'test1234',
        'password123',
        'Example2023!',
        'sample-123;',
        'yourself2024',
        'yourtoken1',
        'Yourmom99',
        'yours_truly_8',
        'yourpass1',
        'your2_key',
        'myexample1',
        'your_пароль_1',
        'example 1',
        'your',
        'yourself',
        'yours_truly',
        'yourpassword',
        'samples',
        'faker',
        'placeholders',
        'myexample',
        'your_пароль',
        'your password',
        'your_password!',
        '(your_password)',
        'API_KEY_HERE',
    ],
)
def test_values_near_the_placeholder_names_are_not_inert(value: str) -> None:
    assert not is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'YOUR_PASSWORD',
        'your_password',
        'your-api-key',
        'my-sample-token',
        'fake_key',
        'example_',
        'dummy',
        'placeholder',
        'YOUR_API_KEY',
        'your.key',
        'your_',
        'my_example',
        'sample.',
        'my-example',
        'fake',
        'sample',
        'YOUR_TOKEN_HERE',
        'your-token-here',
        'example-token',
        'dummy_secret',
        'FAKE-KEY',
        'placeholder-value',
        'your.password.here',
        'my.fake.secret',
        'x_sample',
        'sk-your-key',
        '_example',
        '-example',
        '.example',
        'example-',
        'example.',
        'your-',
        'your_password_',
        'my--sample',
        'your__password',
        'fake-love',
        'dummy.text',
        'sample_data',
        'your-mom',
        'fake_it_till_you_make_it',
        'sample-size',
        'dummy-head',
        'your.domain',
        'example.com',
        'example.net',
        'my.example.org',
        '.env.example',
        'placeholder.png',
        chr(0x17F) + 'ample_x',
        'your_key' + chr(0x212A),
        'your_x' + chr(0x131),
        chr(0x130) + '_example',
    ],
)
def test_placeholder_names_without_a_digit_are_inert(value: str) -> None:
    assert is_inert(value)


def test_a_dummy_label_before_filler_is_filler_and_a_long_run_of_x_before_a_digit_is_no_filler() -> None:
    assert is_filler('example_' + '0' * 16)
    assert is_inert('example_' + '0' * 16)
    assert not is_filler('x' * 16 + '1')
    assert is_inert('x' * 16 + '1')


def test_the_masked_and_placeholder_forms_are_judged_only_in_the_given_range() -> None:
    named = 'k=example123;more'
    unnumbered = 'k=your_password;more'
    masked = 'x abcd****wxyz!'

    assert is_inert(named, 2, 12)
    assert not is_inert(named, 2, 13)
    assert not is_inert(named)
    assert is_inert(unnumbered, 2, 15)
    assert not is_inert(unnumbered, 2, 16)
    assert is_inert(masked, 2, 14)
    assert not is_inert(masked, 2, 15)


def test_many_placeholder_names_before_another_character_are_judged_in_linear_time() -> None:
    text = 'example1.' * 20_000 + '!'
    started = time.perf_counter()
    assert not is_inert(text)
    assert time.perf_counter() - started < 5


def test_many_placeholder_names_without_a_digit_before_another_character_are_judged_in_linear_time() -> None:
    text = 'example.' * 20_000 + '!'
    started = time.perf_counter()
    assert not is_inert(text)
    assert time.perf_counter() - started < 5
