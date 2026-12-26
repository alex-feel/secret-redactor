"""Tests of the inert-value test that the built-in deterministic stages share."""

import random
import time
import tomllib
from importlib.resources import files

import pytest

from benchmark import synth
from secret_redactor.stages import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import _mark_pattern
from secret_redactor.stages._inert import inert_values
from secret_redactor.stages._inert import is_filler
from tests.stages.pattern_lint import lint_violations

is_inert = DEFAULT_INERT_VALUES.is_inert


def test_inert_values_ship_as_package_data() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8'))

    patterns = [*data['patterns'], *data['filler_patterns'], *data['spaced_patterns'], *data['substitution_patterns']]

    assert set(data) == {'words', 'patterns', 'filler_patterns', 'spaced_patterns', 'substitution_patterns'}
    assert all(isinstance(word, str) for word in data['words'])
    assert all(isinstance(pattern, str) for pattern in patterns)


RECOGNIZED = (
    '',
    '***',
    '*',
    'x',
    'xxxx',
    'XXXX',
    '...',
    '<password>',
    '<your api key>',
    '<db-pass.1>',
    '${DB_PASSWORD}',
    '${DB_PASSWORD:-default}',
    '$VAR',
    '$db_password_2',
    '{{password}}',
    '{{ secrets.DB_PASSWORD }}',
    '${{ secrets.DB_PASSWORD }}',
    '${{secrets.DB_PASSWORD}}',
    '%s',
    '%(password)s',
    '{.data.password}',
    '{.data.postgresql-password}',
    '{.items[0].metadata.name}',
    '{.items[*].data.API_TOKEN}',
    '{.data.\\.dockerconfigjson}',
    '{.Pa55w0rdx9}',
    "os.environ['DB_PASSWORD']",
    'os.environ[KEY]',
    'changeme',
    'ChangeMe',
    'example',
    'null',
    'NULL',
    'none',
    'None',
    'true',
    'True',
    'false',
    'FALSE',
)
"""Inert values of every form but filler."""


@pytest.mark.parametrize('value', RECOGNIZED)
def test_inert_values_are_recognized(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'xx1',
        '**a',
        '....',
        '<Xy7#mQ2!>',
        '<a<b>',
        '${a}b',
        '$1abc',
        '{{a}}b',
        '$${{a}}',
        '${{a}}b',
        '%d',
        '%(a)d',
        '{password}',
        '{.a!}',
        '{.a b}',
        '{.a}b',
        '{.a}{.b}',
        '{.data.password',
        '{data.password}',
        '{.Pa55w0rd!x9}',
        'os.environ',
        'changeme1',
        'examples',
        'nullable',
        'truest',
        'Xy7#mQ2!vL9p',
    ],
)
def test_other_values_are_not_inert(value: str) -> None:
    assert not is_inert(value)


LONGEST_MAKE_NAME = 'A' * 64
"""The longest name a reference nested in a command substitution may have."""


@pytest.mark.parametrize(
    'value',
    [
        '[REDACTED]',
        '[MASKED]',
        '[FILTERED]',
        '[hidden]',
        '[password]',
        '[пароль]',
        '[x]',
        '[Ab.Cd-Ef_Gh]',
        '%DB_PASSWORD%',
        '%PGPASSWORD%',
        '%A%',
        '%_1%',
        '$$DB_PASSWORD',
        '$$A',
        '$$_',
        '$${x}',
        '$${DB_PASSWORD:-changeme}',
        '$${}',
        '$$(cat /run/secrets/db_password)',
        '$$(a b)',
        '$(CONFIG_DIR)/keys/app.pem',
        '${CERT_DIR}/tls.key',
        '$HOME/.ssh/id_ed25519',
        '$(A)/x',
        '$A/x/',
        '$HOME/' + 'папка' + '/id_ed25519',
        '$(abspath $(BUILD_DIR)/release.key)',
        '$(echo $(A))',
        '$(a $(B) $(C))',
        f'$(shell cat $({LONGEST_MAKE_NAME}))',
        '$$(cat $(KEY_FILE))',
        '$$HOME/.ssh/id_ed25519',
        '$${CERT_DIR}/tls.key',
        '$$(CONFIG_DIR)/keys/app.pem',
    ],
)
def test_stand_in_forms_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '[hunter2]',
        '[Passw0rd]',
        '[Kq7$vT9!pL]',
        '[a b]',
        '[REDACTED FOR PRIVACY]',
        '[a--b]',
        '[ab..cd]',
        '[_a]',
        '[a-]',
        '[ab.]',
        '[[REDACTED]]',
        '[]',
        '[redacted password 1]',
        '%1A%',
        '%A B%',
        '%DB-PASS%',
        '%%',
        '%DB_PASS:~0,8%',
        '100%secure',
        'Kq7%vT9pL%',
        '%APPDATA%\\app\\secret.key',
        '$$$DB_PASSWORD',
        'Pa$$word',
        'Kq7$$vT9pLm2',
        '$$((1+2))',
        '$$(echo $(cat f))',
        '$${{a}}',
        '$$$HOME/x',
        '$$HOME/',
        '$$HOME//x',
        '$${CERT_DIR:-/etc/ssl}/tls.key',
        '$$(CONFIG_DIR)/keys/$(ENV).pem',
        '$$1/x',
        '$$HOME/x$y',
        '$A/',
        '${A}/x//y',
        '$HOME//x',
        '$HOME/x$y',
        '$(CONFIG_DIR)/keys/$(ENV).pem',
        '${CERT_DIR:-/etc/ssl}/tls.key',
        '$(VAR)Kq7vT9pLm2',
        '$(a-b)/x',
        '${1}/x',
        '$(echo $(cat f))',
        '$(echo $(A B))',
        '$(a $($(B)))',
        '$((1+2))',
        f'$(shell cat $({LONGEST_MAKE_NAME}A))',
    ],
)
def test_values_near_the_stand_in_forms_are_not_inert(value: str) -> None:
    assert not is_inert(value)


@pytest.mark.parametrize('value', ['[' + 'A' * 16 + ']', '%' + 'A' * 16 + '%', '$$' + 'A' * 16])
def test_a_run_of_one_letter_in_a_stand_in_form_is_inert_and_no_filler(value: str) -> None:
    assert is_inert(value)
    assert not is_filler(value)


def test_inert_test_reads_only_the_given_range() -> None:
    text = 'k=changeme;more'

    assert is_inert(text, 2, 10)
    assert not is_inert(text, 2, 11)
    assert not is_inert(text)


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


def uuid_of(*groups: str) -> str:
    return '-'.join(groups)


def uuid_repeating(character: str) -> str:
    return uuid_of(*(character * length for length in (8, 4, 4, 4, 12)))


OUTSIDE_ASCII = ('\u212a', '\u017f', '\u0131', '\u0130')
"""The Kelvin sign, the long s, the dotless i and the capital I with a dot.

Case-insensitive matching takes them for the ASCII letters `k`, `s` and `i`."""


@pytest.mark.parametrize(
    'value',
    [
        '0' * 16,
        'a' * 16,
        'A' * 24,
        'x' * 16,
        'test_' + '0' * 16,
        'abcdefghij_' + '0' * 16,
        'a_b_c_' + '0' * 16,
        'Te_' + '0' * 16,
        'test.' + '0' * 16,
        'test-' + '0' * 16,
        uuid_repeating('0'),
        uuid_repeating('1'),
        uuid_repeating('f'),
        uuid_repeating('F'),
        uuid_repeating('a'),
        'f' * 32,
        'F' * 32,
    ],
)
def test_filler_is_inert(value: str) -> None:
    assert is_filler(value)
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '0' * 15,
        'A' * 15 + 'a',
        'aA' * 8,
        'abcdefghijk_' + '0' * 16,
        'a_b_c_d_' + '0' * 16,
        '1a_' + '0' * 16,
        'a@b_' + '0' * 16,
        '_' + '0' * 16,
        'test__' + '0' * 16,
        'Summer2024-' + '1' * 16,
        'q7Rm2Kx9pL4wZ8vN_' + '0' * 16,
        'AK' + 'IA' + 'X' * 16,
        *(character * 16 for character in OUTSIDE_ASCII),
        *(character + '_' + '0' * 16 for character in OUTSIDE_ASCII),
        uuid_of('0' * 8, '0' * 4, '0' * 4, '0' * 4, '0' * 11 + 'f'),
        uuid_of('f' * 8, 'f' * 4, 'f' * 4, 'f' * 4, 'f' * 11 + 'F'),
        uuid_of('f' * 8, 'F' * 4, 'F' * 4, 'F' * 4, 'F' * 12),
        uuid_repeating('g'),
        uuid_of('f' * 8, 'f' * 4, 'f' * 4, 'f' * 4, 'f' * 11),
    ],
)
def test_values_near_filler_are_neither_filler_nor_inert(value: str) -> None:
    assert not is_filler(value)
    assert not is_inert(value)


@pytest.mark.parametrize('value', [*RECOGNIZED, 'x' * 15, '*' * 16])
def test_the_other_inert_values_are_no_filler(value: str) -> None:
    assert is_inert(value)
    assert not is_filler(value)


def test_the_filler_test_reads_only_the_given_range() -> None:
    run = '0' * 16
    text = f'k={run};more'

    assert is_filler(text, 2, 18)
    assert is_inert(text, 2, 18)
    assert not is_filler(text, 2, 19)
    assert not is_filler(text)
    assert is_filler(run)


STEP_SYMBOLS = ('P2', 'P12', 'Px', 'A0', 'A1', 'A99', 'Z9', 'Z00', 'Zx', 'Q7', 'Mx', 'Ix', 'P0', 'P00', 'K12', 'L2')


@pytest.mark.parametrize('value', STEP_SYMBOLS)
def test_step_symbols_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'p2',
        'pX',
        'ix',
        'P',
        'P123',
        'P2x9',
        'PxX',
        'Pxx',
        'P1x',
        '1A',
        '\u00c42',
        '\u00c912',
        '\u212a2',
        '\u01302',
        '\u212ax',
        '\u04202',
        '\u041f2',
        'P\u00b2',
        'P\u0662',
        '\uff302',
        'P 2',
        'P-2',
        'P_2',
        'P2,',
        'P2.',
        'P2;',
        'Pw',
        'Pa',
        'Pw123',
        'pw1',
        'pA',
        'pa',
        'PW1',
        'pW1',
        'PA1',
        'Pwd1',
        'PwX',
        'Pw1x',
        'P1w',
        '1Pw',
        'PAB',
        'Pw1,',
        'Pw1.',
        'PA,',
        'PA.',
        'Pw 1',
        'P A',
        'P\u00e41',
        'P\u017f1',
        'P\u01311',
        '\u212aa1',
        'P\u212a',
        '\u212aA',
        'P\u0130',
        '\u00c4A',
        'P\u00c4',
        '\u0420A',
        'P\u04301',
        'Pw\u00b2',
        'Pw\u0662',
        '\uff30w1',
        '\uff30A',
    ],
)
def test_values_near_the_step_symbols_are_not_inert(value: str) -> None:
    assert not is_inert(value)


def test_a_step_symbol_is_judged_only_in_the_given_range() -> None:
    text = 'k=P2;more'

    assert is_inert(text, 2, 4)
    assert not is_inert(text, 2, 5)
    assert not is_inert(text)


@pytest.mark.parametrize(
    'value',
    [
        'Pw1',
        'Pq12',
        'Pa12',
        'Aa0',
        'Zz9',
        'Aa00',
        'Zz99',
        'Ab1',
        'Xy7',
        'Tm42',
        'Px1',
        'PA',
        'PB',
        'PW',
        'AA',
        'ZZ',
        'AZ',
        'KQ',
        'PX',
    ],
)
def test_wider_step_symbols_are_inert(value: str) -> None:
    assert is_inert(value)


def test_a_wider_step_symbol_is_judged_only_in_the_given_range() -> None:
    assert is_inert('k=Pw1;more', 2, 5)
    assert is_inert('k=PA.x', 2, 4)
    assert not is_inert('k=Pw1;more', 2, 6)
    assert not is_inert('k=PA.x', 2, 5)
    assert not is_inert('k=Pw1;more')


KIND_RNG = random.Random(20261226)


def random_letters(count: int, alphabet: str = 'abcdefghijklmnopqrstuvwxyz') -> str:
    return synth.random_string(KIND_RNG, alphabet, count)


@pytest.mark.parametrize(
    'value',
    [
        '[REDACTED:password]',
        '[REDACTED:generic-api-key]',
        '[REDACTED:cloud-access-token-id]',
        '[REDACTED:api_key]',
        '[REDACTED:api.key]',
        '[REDACTED:api:key]',
        '[REDACTED:Api-Token]',
        '[redacted:password]',
        '[REDACTED:ner:EMAIL]',
        '[REDACTED:EMAIL]',
        '<redacted:api-key>',
        '<REDACTED:PASSWORD>',
        '**REDACTED:password**',
        '***REDACTED:token***',
        '***REDACTED***',
        '**REDACTED**',
        '**REDACTED****',
        '[REDACTED:auth]',
    ],
)
def test_another_tools_mark_with_a_listed_kind_is_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '[REDACTED:cloud-access-token-id-key]',
        '[REDACTED:api--key]',
        '[REDACTED:-token]',
        '[REDACTED:token-]',
        '[REDACTED:]',
        '[REDACTED:token1]',
        '[REDACTED:sha256:9f2c41ab]',
        '[REDACTED:api key]',
        '[REDACTED:password]x',
        'x[REDACTED:password]',
        '*REDACTED:password*',
        '*REDACTED**',
        '**REDACTED*',
        '*REDACTED*',
        '(REDACTED:password)',
        '[REDACTED:password>',
        '<REDACTED:password]',
        '**REDACTED:password*',
    ],
)
def test_values_near_another_tools_mark_are_not_inert(value: str) -> None:
    assert not is_inert(value)


def test_a_mark_whose_kind_is_random_letters_is_not_inert() -> None:
    assert not is_inert(f'[REDACTED:{random_letters(12)}]')
    assert not is_inert(f'[REDACTED:{random_letters(12, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")}]')
    assert not is_inert(f'[REDACTED:ner:{random_letters(12)}]')
    assert not is_inert(f'**REDACTED:{random_letters(12)}**')


def test_the_bare_word_redacted_is_inert_in_any_case_and_not_when_glued() -> None:
    assert is_inert('REDACTED')
    assert is_inert('redacted')
    assert is_inert('Redacted')
    assert not is_inert('REDACTEDKq7vT9pLm2')
    assert not is_inert('Kq7vT9pLm2REDACTED')


@pytest.mark.parametrize(
    'value',
    [
        '$env:DB_PASSWORD',
        '$Env:DbPassword',
        '$script:ApiKey',
        '$global:Token',
        '$local:Token',
        '$private:Token',
        '$using:Password',
        '$workflow:Password',
        '$variable:Secret',
        '$env:_x1',
        '!DB_PASSWORD!',
        '!DB_PASS!',
        '!_x1!',
        "[parameters('adminPassword')]",
        "[variables('dbPassword')]",
        "[parameters('admin.Password-1')]",
        '%env(DB_PASSWORD)%',
        '%env(default::API_KEY)%',
        '%env(key:database_password:json:file:SECRETS_FILE)%',
        '$__env{DB_PASSWORD}',
        '$__file{/etc/secrets/db_password}',
        '$__vault{database:database/creds/grafana:password}',
        "<%= ENV['DB_PASSWORD'] %>",
        '<%= ENV["DB_PASSWORD"] %>',
        "<%= ENV.fetch('DB_PASSWORD') %>",
        "<%= ENV.fetch('DB_PASSWORD', nil) %>",
        "<%=ENV['DB_PASSWORD']-%>",
    ],
)
def test_named_secret_references_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '$alias:secret',
        '$function:Secret',
        '$c:Secret',
        '$env:1PASSWORD',
        '$env:DB-PASSWORD',
        '$env:DB_PASSWORD;x',
        '$env:',
        '!1PASSWORD!',
        '!DB PASSWORD!',
        '!!',
        '!DB_PASSWORD',
        '[parameters("adminPassword")]',
        "[reference('adminPassword')]",
        "[parameters('1admin')]",
        "[parameters('adminPassword')]x",
        '%env(DB-PASSWORD)%',
        '%env(DB_PASSWORD',
        '%env(DB_PASSWORD:)%',
        '%env()%',
        '$__env{}',
        '$__env{DB PASSWORD}',
        '$__store{DB_PASSWORD}',
        '$__env{DB_PASSWORD}x',
        "<%= ENV.fetch('DB_PASSWORD', 'fallback') %>",
        "<%= ENV['DB_PASSWORD'] || 'fallback' %>",
        "<%= 'literal' %>",
        "<%= ENV['1DB'] %>",
        "<%= ENV['DB_PASSWORD'] %>x",
    ],
)
def test_values_near_the_named_secret_references_are_not_inert(value: str) -> None:
    assert not is_inert(value)


def test_the_mark_kinds_follow_the_words_the_inert_values_are_built_from() -> None:
    own = inert_values(frozenset({'mytool'}))
    empty = inert_values(frozenset())

    assert own.mark_kind_words == frozenset({'mytool'})
    assert own.is_inert('[REDACTED:mytool]')
    assert own.is_inert('[REDACTED:MyTool-mytool]')
    assert not own.is_inert('[REDACTED:password]')
    assert not empty.is_inert('[REDACTED:password]')
    assert not empty.is_inert('**REDACTED:password**')
    assert empty.is_inert('**REDACTED**')
    assert empty.is_inert('***REDACTED***')
    assert empty.is_inert('REDACTED')
    assert empty.is_inert('$env:DB_PASSWORD')


def test_equal_word_sets_share_one_inert_value_object() -> None:
    assert inert_values(frozenset({'a', 'b'})) is inert_values(frozenset({'b', 'a'}))
    assert inert_values(DEFAULT_MARK_KIND_WORDS) is DEFAULT_INERT_VALUES
    assert DEFAULT_INERT_VALUES.mark_kind_words == DEFAULT_MARK_KIND_WORDS


@pytest.mark.parametrize('words', [DEFAULT_MARK_KIND_WORDS, frozenset({'token'}), frozenset()])
def test_the_built_mark_pattern_passes_the_shape_lint(words: frozenset[str]) -> None:
    assert lint_violations(_mark_pattern(words)) == []


@pytest.mark.parametrize(
    'text',
    [
        '[redacted:' + 'token-' * 170_000,
        '**redacted:' + 'api_' * 250_000,
        '%env(' + 'a:' * 500_000,
        '<%= ENV[' + "'a'" * 330_000,
    ],
    ids=['mark', 'stars', 'symfony', 'erb'],
)
def test_a_long_token_that_opens_a_new_form_and_never_closes_it_is_judged_in_linear_time(text: str) -> None:
    started = time.perf_counter()
    assert not is_inert(text)
    assert time.perf_counter() - started < 5
