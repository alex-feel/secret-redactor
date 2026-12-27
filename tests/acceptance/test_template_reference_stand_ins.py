"""Build and template reference forms written in place of a secret stay as written.

Maven resource filtering and Ant filter sets write a property as a token between `@` signs, as
`@db.password@` or `@API_KEY@`; Perl and CMake read an environment or cache entry as `$ENV{NAME}`
or `$CACHE{NAME}`; Ruby, Octopus Deploy and the Replace Tokens task interpolate one name as
`#{password}` or `#{NAME}#`; and a format string holds a positional field such as `{0}`. The default
rules leave each of these as written in every credential position, while a field that is the value
of a parameter of a `;`-separated connection string, a value glued to a form, and a form with
another character inside stay replaced. The cost: a password written exactly as such a form, as
`@let.me.in@`, `$ENV{Summer}`, `#{Summer}` or `{42}`, is not reported by the rules.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

REPLACED = 'password=[redacted password 1]'

AS_WRITTEN = [
    'password=@db.password@',
    '(password=@db.password@)',
    'spring.datasource.password=@DB_PASSWORD@',
    'mysql --password=@API_KEY@ app',
    'api_key: "@API_KEY@"',
    '<password>@jdbc.password@</password>',
    'password=@let.me.in@',
    'password=@LETMEIN@',
    'password=$ENV{DB_PASSWORD}',
    'DB_PASSWORD=$CACHE{KEY_PASSWORD}',
    'https://admin:$ENV{DB_PASS}@db.example.com/app',
    'password=$ENV{Summer}',
    'password=$env{db_password}',
    'password=#{password}',
    'Password=#{Octopus.Action.Password}',
    'token: #{API_TOKEN}#',
    'password="#{@db_password}"',
    'password=#{keys[0]}',
    'password="#{ENV[\'DB_PASSWORD\']}"',
    'password: "#{ENV[\'DB_PASSWORD\']}"',
    'Server=db;Uid=app;Pwd=#{DbPassword};',
    'password=#{Summer}',
    'password={0}',
    'mysql --password={1} app',
    'Authorization: Bearer {0}',
    'password="{0}"',
    'pwd={}',
    'password={0:s}',
    'password={0,-12}',
    'https://admin:{0}@db.example.com/app',
    'Server=db; Password={1}',
    'password={42}',
    'password={0:Summer!}',
    'password=%DB_PASSWORD%',
    'mysql -u root -p{0} app',
    'sqlcmd -S db.example.com -U sa -P {0}',
    'mysql -u root -p@db.password@ app',
    'sqlcmd -S db.example.com -U sa -P #{password}',
    'deploy --password $ENV{DB_PASSWORD} --verbose',
    'Server=db;Uid=sa;Password="{1}";',
    "Server=db;Uid=sa;Password='{1}';",
    '"password={0}"',
    'cmd = "mysql --password={0} app"',
    'password={0}, user=bob',
    'String.Format("Password={0}", pw)',
    'a;b\npassword={0}',
    'The password is $ENV{DB_PASSWORD}.',
    'password: #{password}.',
    'Use the password @API_KEY@ for the staging host.',
]

KEPT_REPLACED = {
    'password=@Summer2024@': REPLACED,
    'password=@pass@': REPLACED,
    'password=@Db.Password@': REPLACED,
    'password=@MY-PASS@': REPLACED,
    'password=x@pass@': REPLACED,
    'password=@db.password': REPLACED,
    'password=$opt{password}': REPLACED,
    'password=$ENV{X}Summer24': REPLACED,
    'password=$ENV{F1y!}': REPLACED,
    'my $password = $opt{password};': 'my $password = [redacted password 1]',
    'password=#{1234}': REPLACED,
    'password=Pass#{word}': REPLACED,
    'Server=db;Uid=sa;Password={1};': 'Server=db;Uid=sa;Password=[redacted password 1];',
    'Server=db;Pwd={12}': 'Server=db;Pwd=[redacted password 1]',
    'Pwd={7};': 'Pwd=[redacted password 1];',
    'password={123}': REPLACED,
    'password={1234}': REPLACED,
    'password={12}x': REPLACED,
    'password={password}': REPLACED,
    'Server=db;Pwd={Summer};': 'Server=db;Pwd=[redacted password 1];',
    'conn = "Server={0};Database={1};User Id={2};Password={3};"': (
        'conn = "Server={0};Database={1};User Id={2};Password=[redacted password 1];"'
    ),
    'conn = "Server={0};Database={1};User Id={2};Password={3}"': (
        'conn = "Server={0};Database={1};User Id={2};Password=[redacted password 1]"'
    ),
    'jdbc:sqlserver://db.example.com;user=app;password={0}': (
        'jdbc:sqlserver://db.example.com;user=app;password=[redacted password 1]'
    ),
    'sqlcmd -S db.example.com -U sa -P {0};': 'sqlcmd -S db.example.com -U sa -P [redacted password 1];',
    'Server=db;Uid=sa;Password={1} ;': 'Server=db;Uid=sa;Password=[redacted password 1] ;',
    'password={123}.': REPLACED,
    'password={123},': REPLACED,
    'password={123})': REPLACED,
    'password=@pass@.': REPLACED,
    'password=Pass#{word}.': REPLACED,
    'password=$opt{password}.': REPLACED,
    '(password=@pass@)': '(password=[redacted password 1])',
    'password = @pass@;': 'password = [redacted password 1]',
}

CUT_BY_A_QUOTE_OR_A_BLANK = [
    "password=$ENV{'DB_PASSWORD'}",
    "password=#{ENV.fetch('DB_PASSWORD', 'review-state')}",
    'password=#{pass word}',
    "password=#{ENV['DB_PASSWORD']}",
]


def redacted(text: str) -> str:
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize('text', AS_WRITTEN)
def test_a_template_reference_form_stays_as_written(text: str) -> None:
    assert redacted(text) == text


@pytest.mark.parametrize(('text', 'expected'), KEPT_REPLACED.items())
def test_a_value_beside_or_unlike_the_forms_stays_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected


@pytest.mark.parametrize('text', CUT_BY_A_QUOTE_OR_A_BLANK)
def test_a_value_cut_by_a_quote_or_a_blank_has_its_first_token_replaced(text: str) -> None:
    assert redacted(text).startswith(REPLACED)


def test_a_connection_string_parameter_after_a_long_run_of_words_stays_replaced() -> None:
    text = 'a;' + 'lorem ipsum ' * 20 + 'password={0}'

    assert redacted(text) == text.removesuffix('{0}') + '[redacted password 1]'
