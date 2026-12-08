"""Tests of the text scanning that the built-in deterministic stages share."""

import math
import tomllib
from importlib.resources import files
from itertools import pairwise

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._text import Candidate
from secret_redactor.stages._text import Parameter
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import find_url
from secret_redactor.stages._text import is_inert
from secret_redactor.stages._text import parse_url
from secret_redactor.stages._text import shannon_entropy
from secret_redactor.stages._text import split_assignment
from secret_redactor.stages._text import split_markdown
from secret_redactor.stages._text import starts_url
from secret_redactor.stages._text import strip_trailing_mark
from secret_redactor.stages._text import trailing_mark_end

ADMINISTRATOR_RU = '\u0430\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u0430'
"""The Russian word for 'of the administrator', written with escapes so the source holds only ASCII."""

PLACEHOLDER = '[redacted password 1]'


def texts(text: str, intervals: list[Interval] | tuple[Interval, ...]) -> list[str]:
    return [text[start:end] for start, end in intervals]


def interval_of(text: str, part: str, occurrence: int = 0) -> Interval:
    start = -1
    for _ in range(occurrence + 1):
        start = text.index(part, start + 1)
    return start, start + len(part)


# The token scan


def test_tokens_are_runs_between_whitespace_backticks_and_quotes() -> None:
    text = 'run `make` with "a b"\tand \'c\'\nnext'

    assert texts(text, TextView(text).tokens) == ['run', 'make', 'with', 'a', 'b', 'and', 'c', 'next']


def test_tokens_keep_punctuation_and_angle_brackets() -> None:
    text = 'pass <a>b(c)!d;e&f=g:h, end.'

    assert texts(text, TextView(text).tokens) == ['pass', '<a>b(c)!d;e&f=g:h,', 'end.']


def test_unicode_whitespace_ends_a_token() -> None:
    text = 'left\u00a0right\u2003end'

    assert texts(text, TextView(text).tokens) == ['left', 'right', 'end']


def test_placeholders_are_hard_delimiters_of_tokens() -> None:
    text = f'ab{PLACEHOLDER}cd {PLACEHOLDER}'
    view = TextView(text)

    assert texts(text, view.tokens) == ['ab', 'cd']
    assert view.placeholders == (interval_of(text, PLACEHOLDER), interval_of(text, PLACEHOLDER, 1))


def test_back_to_back_placeholders_leave_no_token() -> None:
    text = PLACEHOLDER * 3

    assert TextView(text).tokens == ()


def test_tokens_use_the_configured_placeholder_form() -> None:
    form = PlaceholderFormat('<<{kind}#{n}>>')
    text = 'a<<token#2>>b [redacted token 1]'

    assert texts(text, TextView(text, form).tokens) == ['a', 'b', '[redacted', 'token', '1]']


def test_token_end_stops_at_a_delimiter_or_a_placeholder() -> None:
    text = f'abc def gh{PLACEHOLDER}'
    view = TextView(text)

    assert view.token_end(0) == 3
    assert view.token_end(1) == 3
    assert view.token_end(3) == 3
    assert view.token_end(8) == 10
    assert view.token_end(10) == 10
    assert view.token_end(15) == 15
    assert view.token_end(len(text)) == len(text)


# Placeholder lookups


def test_touches_placeholder_counts_overlap_and_adjacency() -> None:
    text = f'ab {PLACEHOLDER} cd'
    view = TextView(text)
    start, end = interval_of(text, PLACEHOLDER)

    assert view.touches_placeholder(0, start)
    assert view.touches_placeholder(end, end + 2)
    assert view.touches_placeholder(start + 2, start + 4)
    assert not view.touches_placeholder(0, start - 1)
    assert not view.touches_placeholder(end + 1, end + 3)


def test_overlaps_placeholder_ignores_adjacency() -> None:
    text = f'ab {PLACEHOLDER} cd'
    view = TextView(text)
    start, end = interval_of(text, PLACEHOLDER)

    assert not view.overlaps_placeholder(0, start)
    assert not view.overlaps_placeholder(end, end + 2)
    assert view.overlaps_placeholder(start - 1, start + 1)
    assert view.overlaps_placeholder(end - 1, end + 1)


def test_a_text_without_placeholders_touches_none() -> None:
    view = TextView('plain text')

    assert not view.touches_placeholder(0, 5)
    assert not view.overlaps_placeholder(0, 5)


# The value end


def test_unquoted_value_runs_to_whitespace_backtick_or_quote() -> None:
    text = 'k=abc def k=ghi`x k=jkl"y'
    view = TextView(text)

    assert view.value_at(2) == (2, 5)
    assert texts(text, [view.value_at(12)]) == ['ghi']
    assert texts(text, [view.value_at(20)]) == ['jkl']


def test_unquoted_value_keeps_inner_punctuation() -> None:
    text = 'k=a&b;c=d<e>/f:g.'

    assert texts(text, [TextView(text).value_at(2)]) == ['a&b;c=d<e>/f:g.']


def test_quoted_value_runs_to_its_closing_quote_across_spaces() -> None:
    for quote in '"\'`':
        text = f'k={quote}a b;c{quote} rest'

        assert texts(text, [TextView(text).value_at(2)]) == ['a b;c']


def test_quoted_value_is_empty_when_the_quotes_hold_nothing() -> None:
    text = 'k="" rest'

    assert TextView(text).value_at(2) == (3, 3)


def test_unclosed_quote_reads_the_value_unquoted() -> None:
    text = 'k="abc def'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_quoted_value_never_crosses_a_line_break() -> None:
    text = 'k="abc\nnext" more'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_parameter_value_ends_only_before_the_next_parameter() -> None:
    text = 'Server=db;Password=p&ss;w0rd&x;Database=main&Mode=ro'
    view = TextView(text)
    start = text.index('p&ss')

    assert texts(text, [view.value_at(start, parameters=True)]) == ['p&ss;w0rd&x']
    assert texts(text, [view.value_at(start)]) == ['p&ss;w0rd&x;Database=main&Mode=ro']


def test_parameter_value_needs_a_name_and_equals_sign_to_end() -> None:
    text = 'pwd=a;b;-c=d;e f'

    assert texts(text, [TextView(text).value_at(4, parameters=True)]) == ['a;b;-c=d;e']


def test_value_stops_at_a_placeholder() -> None:
    text = f'k=abc{PLACEHOLDER}def'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_quoted_value_stops_at_a_placeholder_inside_the_quotes() -> None:
    text = f'k="abc{PLACEHOLDER}def" more'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_value_at_a_placeholder_is_empty() -> None:
    text = f'k={PLACEHOLDER}rest'
    view = TextView(text)

    assert view.value_at(2) == (2, 2)
    assert view.value_at(5) == (5, 5)


def test_value_at_the_end_of_the_text_is_empty() -> None:
    text = 'k='

    assert TextView(text).value_at(2) == (2, 2)


# The value-shape test


@pytest.mark.parametrize(
    'value',
    [
        'Xy7#mQ2!vL9p',
        '-Xy7#mQ2!vL9',
        '/Xy7#mQ2!vL9',
        '-1a=b c d',
        'abc123def456',
        'letters-and-1',
    ],
)
def test_value_shaped_values_pass(value: str) -> None:
    text = f'k={value}'
    view = TextView(text)

    assert view.is_value_shaped(2, len(text), min_length=6)


def test_value_shorter_than_min_length_fails() -> None:
    view = TextView('k=Xy7#mQ')

    assert not view.is_value_shaped(2, 8, min_length=7)
    assert view.is_value_shaped(2, 8, min_length=6)


@pytest.mark.parametrize(
    'value',
    [
        'changeme',
        '********',
        'xxxxxxxx',
        '<password>',
        '${DB_PASSWORD}',
        '{{ secrets.token }}',
        '$PASSWORD',
    ],
)
def test_inert_value_fails(value: str) -> None:
    view = TextView(value)

    assert not view.is_value_shaped(0, len(value), min_length=1)


@pytest.mark.parametrize('flag', ['--verbose', '-v', '--dry-run', '--output-file=report.txt', '-o=Xy7#mQ2!'])
def test_cli_flag_fails(flag: str) -> None:
    view = TextView(flag)

    assert not view.is_value_shaped(0, len(flag), min_length=1)


@pytest.mark.parametrize('path', ['/etc/ssl/certs', './build/out.txt', '../shared/lib-1.2', '~/.config/tool_rc'])
def test_path_fails(path: str) -> None:
    view = TextView(path)

    assert not view.is_value_shaped(0, len(path), min_length=1)


def test_value_starting_like_a_path_with_other_characters_passes() -> None:
    value = '/etc/ssl?Xy7'
    view = TextView(value)

    assert view.is_value_shaped(0, len(value), min_length=1)


@pytest.mark.parametrize('url', ['https://example.com/x', 'postgres://example.net', 'git+ssh://example.org/repo'])
def test_url_fails(url: str) -> None:
    view = TextView(url)

    assert not view.is_value_shaped(0, len(url), min_length=1)


@pytest.mark.parametrize(
    'value',
    ['reset', 'X-Request-Id', 'snake_case_name', 'secret_redactor.stages', 'camelCaseName', ADMINISTRATOR_RU],
)
def test_letters_joined_by_separators_fail(value: str) -> None:
    view = TextView(value)

    assert not view.is_value_shaped(0, len(value), min_length=1)


def test_value_touching_a_placeholder_fails() -> None:
    text = f'Xy7#mQ2!vL9p{PLACEHOLDER}Xy7#mQ2!vL9p'
    view = TextView(text)
    start, end = interval_of(text, PLACEHOLDER)

    assert not view.is_value_shaped(0, start, min_length=1)
    assert not view.is_value_shaped(end, len(text), min_length=1)


def test_value_shape_reads_only_the_given_range() -> None:
    text = 'reset Xy7#mQ2!vL9p reset'

    assert view_shapes(text, 'Xy7#mQ2!vL9p')
    assert not view_shapes(text, 'reset')


def view_shapes(text: str, part: str) -> bool:
    start, end = interval_of(text, part)
    return TextView(text).is_value_shaped(start, end, min_length=1)


# Inert values


def test_inert_values_ship_as_package_data() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8'))

    assert set(data) == {'words', 'patterns'}
    assert all(isinstance(word, str) for word in data['words'])
    assert all(isinstance(pattern, str) for pattern in data['patterns'])


@pytest.mark.parametrize(
    'value',
    [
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
        '%s',
        '%(password)s',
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
    ],
)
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
        '%d',
        '%(a)d',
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


def test_inert_test_reads_only_the_given_range() -> None:
    text = 'k=changeme;more'

    assert is_inert(text, 2, 10)
    assert not is_inert(text, 2, 11)
    assert not is_inert(text)


# Shannon entropy


@pytest.mark.parametrize(('value', 'bits'), [('', 0.0), ('aaaa', 0.0), ('abab', 1.0), ('abcd', 2.0), ('abcdefgh', 3.0)])
def test_shannon_entropy_in_bits_per_character(value: str, bits: float) -> None:
    assert shannon_entropy(value) == pytest.approx(bits)


def test_shannon_entropy_of_an_uneven_distribution() -> None:
    expected = -(0.75 * math.log2(0.75) + 0.25 * math.log2(0.25))

    assert shannon_entropy('aaab') == pytest.approx(expected)


# The trailing-mark strip


@pytest.mark.parametrize('mark', ['.', ',', ';', ':', '!', '?'])
def test_one_sentence_mark_before_whitespace_is_stripped(mark: str) -> None:
    text = f'Xy7#mQ2{mark}{mark} next'

    assert strip_trailing_mark(text, 0, 9) == 8


@pytest.mark.parametrize('closer', [')', ']', '}', '>'])
def test_an_unbalanced_closer_at_the_end_of_text_is_stripped(closer: str) -> None:
    text = f'(see Xy7#mQ2{closer}'

    assert strip_trailing_mark(text, 5, len(text)) == len(text) - 1


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']'), ('{', '}'), ('<', '>')])
def test_a_balanced_closer_is_kept(opener: str, closer: str) -> None:
    text = f'Xy7{opener}mQ2{closer}'

    assert strip_trailing_mark(text, 0, len(text)) == len(text)


def test_no_mark_is_stripped_before_other_characters() -> None:
    text = 'Xy7#mQ2.`'

    assert strip_trailing_mark(text, 0, 8) == 8


def test_other_trailing_characters_are_kept() -> None:
    text = 'Xy7#mQ2# Xy7#mQ2='

    assert strip_trailing_mark(text, 0, 8) == 8
    assert strip_trailing_mark(text, 9, len(text)) == len(text)


def test_strip_of_an_empty_range_changes_nothing() -> None:
    assert strip_trailing_mark('a', 1, 1) == 1


def test_trailing_mark_end_prefers_the_stripped_form() -> None:
    text = 'Xy7#mQ2!vL. next'

    assert trailing_mark_end(text, 0, 11, min_length=10) == 10


def test_trailing_mark_end_keeps_the_mark_when_the_stripped_form_is_too_short() -> None:
    text = 'Xy7#mQ2!vL. next'

    assert trailing_mark_end(text, 0, 11, min_length=11) == 11


def test_trailing_mark_end_without_a_mark_is_the_end() -> None:
    text = 'Xy7#mQ2!vL next'

    assert trailing_mark_end(text, 0, 10, min_length=4) == 10


# Markdown link splitting


@pytest.mark.parametrize(
    ('token', 'expected'),
    [
        ('[docs](guide/setup.md)', ['docs', 'guide/setup.md']),
        ('[docs](https://example.com/a_(b))', ['docs', 'https://example.com/a_(b)']),
        ('[docs](guide.md).', ['docs', 'guide.md', '.']),
        ('[a](b)[c](d)', ['a', 'b', 'c', 'd']),
        ('[label](target', ['label', 'target']),
        ('(Xy7#mQ2)', ['Xy7#mQ2)']),
        ('[Xy7#mQ2]', ['Xy7#mQ2]']),
        ('plain', ['plain']),
        ('[](x)', ['x']),
        ('[', []),
    ],
)
def test_split_markdown(token: str, expected: list[str]) -> None:
    text = f'say {token} now'
    start = text.index(token)

    assert texts(text, split_markdown(text, start, start + len(token))) == expected


# The assignment split


@pytest.mark.parametrize(
    ('token', 'name', 'value'),
    [
        ('NAME=value', 'NAME', 'value'),
        ('db.pass-word_1=a=b', 'db.pass-word_1', 'a=b'),
        ('_x:value', '_x', 'value'),
        ('NAME:=value', 'NAME', 'value'),
        ('NAME=', 'NAME', ''),
        ('user:Xy7#mQ2', 'user', 'Xy7#mQ2'),
    ],
)
def test_split_assignment(token: str, name: str, value: str) -> None:
    text = f' {token} '
    result = split_assignment(text, 1, 1 + len(token))

    assert result is not None
    assert texts(text, list(result)) == [name, value]


@pytest.mark.parametrize('token', ['1abc=x', 'a+b=x', '=x', ':x', 'plain', 'a b', '-flag=x'])
def test_no_assignment_split_without_an_identifier_like_name(token: str) -> None:
    assert split_assignment(token, 0, len(token)) is None


# URL finding and parsing


def test_find_url_returns_the_start_of_the_scheme() -> None:
    text = 'jdbc:postgresql://example.com/db'

    assert find_url(text, 0, len(text)) == text.index('postgresql')


def test_find_url_skips_a_separator_without_a_scheme() -> None:
    text = '1+2:// x-://y ://z https://example.com'

    assert find_url(text, 0, len(text)) == text.index('x-://')
    assert find_url(text, text.index('y'), len(text)) == text.index('https')


def test_find_url_finds_nothing_without_a_separator() -> None:
    assert find_url('example.com/path', 0, 16) is None


def test_find_url_stays_inside_its_range() -> None:
    text = 'https://example.com'

    assert find_url(text, 1, len(text)) == 1
    assert find_url(text, 0, 7) is None


def test_starts_url() -> None:
    assert starts_url('git+ssh://example.org', 0, 21)
    assert not starts_url('x git+ssh://example.org', 0, 23)
    assert not starts_url('1http://example.org', 0, 19)


def test_parse_url_with_every_component() -> None:
    text = 'https://alice:p@ss:w0rd@example.com:8443/api/v1/?token=abc&q=1#access_token=def&state=x'
    url = parse_url(text, 0, len(text))

    assert (url.start, url.end) == (0, len(text))
    assert texts(text, [url.scheme]) == ['https']
    assert url.user is not None
    assert url.password is not None
    assert texts(text, [url.user, url.password]) == ['alice', 'p@ss:w0rd']
    assert url.host is not None
    assert url.port is not None
    assert texts(text, [url.host, url.port]) == ['example.com', '8443']
    assert texts(text, url.path) == ['api', 'v1']
    assert [parameter_texts(text, parameter) for parameter in url.query] == [('token', 'abc'), ('q', '1')]
    assert url.fragment is not None
    assert texts(text, [url.fragment]) == ['access_token=def&state=x']
    assert [parameter_texts(text, parameter) for parameter in url.fragment_parameters] == [
        ('access_token', 'def'),
        ('state', 'x'),
    ]


def parameter_texts(text: str, parameter: Parameter) -> tuple[str, str | None]:
    name = text[parameter.name[0] : parameter.name[1]]
    if parameter.value is None:
        return name, None
    return name, text[parameter.value[0] : parameter.value[1]]


def test_parse_url_with_only_a_host() -> None:
    text = 'https://example.com'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['example.com']
    assert (url.user, url.password, url.port, url.fragment) == (None, None, None, None)
    assert (url.path, url.query, url.fragment_parameters) == ((), (), ())


def test_parse_url_password_without_a_user() -> None:
    text = 'redis://:Xy7!mQ2@example.com:6379'
    url = parse_url(text, 0, len(text))

    assert url.user is None
    assert url.password is not None
    assert texts(text, [url.password]) == ['Xy7!mQ2']


def test_a_number_sign_in_the_userinfo_ends_the_authority() -> None:
    text = 'redis://:Xy7#mQ2@example.com'
    url = parse_url(text, 0, len(text))

    assert url.password is None
    assert url.host is not None
    assert texts(text, [url.host]) == [':Xy7']


def test_parse_url_user_without_a_password() -> None:
    text = 'ssh://git@example.com/repo'
    url = parse_url(text, 0, len(text))

    assert url.user is not None
    assert texts(text, [url.user]) == ['git']
    assert url.password is None


def test_userinfo_runs_to_the_last_at_sign_before_the_path() -> None:
    text = 'https://bob:a@b@example.com/x@y'
    url = parse_url(text, 0, len(text))

    assert url.password is not None
    assert url.host is not None
    assert texts(text, [url.password, url.host]) == ['a@b', 'example.com']


def test_parse_url_bracketed_host_with_port() -> None:
    text = 'postgres://[::1]:5432/db'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert url.port is not None
    assert texts(text, [url.host, url.port]) == ['[::1]', '5432']


def test_parse_url_bracketed_host_without_port() -> None:
    text = 'postgres://[::1]/db'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['[::1]']
    assert url.port is None


def test_non_numeric_port_stays_part_of_the_host() -> None:
    text = 'https://example.com:abc/x'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['example.com:abc']
    assert url.port is None


def test_path_segments_skip_empty_ones() -> None:
    text = 'https://example.com//a///b/'
    url = parse_url(text, 0, len(text))

    assert texts(text, url.path) == ['a', 'b']


def test_query_value_keeps_ampersand_not_followed_by_a_parameter() -> None:
    text = 'https://example.com/?password=p&ss;w0rd&&x&next=1;b=2'
    url = parse_url(text, 0, len(text))

    assert [parameter_texts(text, parameter) for parameter in url.query] == [
        ('password', 'p&ss;w0rd&&x'),
        ('next', '1'),
        ('b', '2'),
    ]


def test_query_parameter_without_equals_sign_has_no_value() -> None:
    text = 'https://example.com/?flag'
    url = parse_url(text, 0, len(text))

    assert [parameter_texts(text, parameter) for parameter in url.query] == [('flag', None)]


def test_query_parameter_with_empty_value_has_no_value() -> None:
    text = 'https://example.com/?token=&a=1'
    url = parse_url(text, 0, len(text))

    assert [parameter_texts(text, parameter) for parameter in url.query] == [('token', None), ('a', '1')]


def test_fragment_without_parameters_is_one_name() -> None:
    text = 'https://example.com/page#section-2'
    url = parse_url(text, 0, len(text))

    assert url.fragment is not None
    assert texts(text, [url.fragment]) == ['section-2']
    assert [parameter_texts(text, parameter) for parameter in url.fragment_parameters] == [('section-2', None)]


def test_query_without_path() -> None:
    text = 'https://example.com?key=v#f'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['example.com']
    assert url.path == ()
    assert [parameter_texts(text, parameter) for parameter in url.query] == [('key', 'v')]


def test_url_with_empty_authority_has_no_host() -> None:
    text = 'file:///etc/hosts'
    url = parse_url(text, 0, len(text))

    assert url.host is None
    assert texts(text, url.path) == ['etc', 'hosts']


# URLs of a text


def test_urls_of_a_text_run_to_the_end_of_their_piece() -> None:
    text = 'see [docs](https://example.com/a) or <https://example.org/b> and https://example.net/c).'
    view = TextView(text)

    assert [text[url.start : url.end] for url in view.urls] == [
        'https://example.com/a',
        'https://example.org/b>',
        'https://example.net/c).',
    ]


def test_url_ends_at_a_placeholder() -> None:
    text = f'https://bob:{PLACEHOLDER}@example.com/x'
    view = TextView(text)

    assert [text[url.start : url.end] for url in view.urls] == ['https://bob:']
    assert view.urls[0].password is None


def test_url_inside_an_assignment_value_is_found() -> None:
    text = 'DATABASE_URL=postgres://app:Xy7@example.com/main'
    view = TextView(text)

    assert [text[url.start : url.end] for url in view.urls] == ['postgres://app:Xy7@example.com/main']


def test_url_lookup_by_offset() -> None:
    text = 'a https://example.com/x b'
    view = TextView(text)

    assert view.url_containing(text.index('example')) is view.urls[0]
    assert view.url_containing(0) is None
    assert view.url_containing(len(text) - 1) is None


# Candidates for the entropy and password-shape rules


def candidate_texts(text: str) -> list[tuple[str, str | None]]:
    result: list[tuple[str, str | None]] = []
    for candidate in TextView(text).candidates():
        value = None if candidate.value is None else text[candidate.value[0] : candidate.value[1]]
        result.append((text[candidate.piece[0] : candidate.piece[1]], value))
    return result


def test_candidates_are_the_scanned_tokens() -> None:
    assert candidate_texts('one two `three`') == [('one', None), ('two', None), ('three', None)]


def test_candidates_split_markdown_links_and_skip_url_pieces() -> None:
    assert candidate_texts('[label](https://example.com/x) (Xy7#mQ2)') == [('label', None), ('Xy7#mQ2)', None)]


def test_candidates_skip_any_piece_holding_a_url() -> None:
    assert candidate_texts('LINK=https://example.com/x jdbc:mysql://example.org') == []


def test_candidate_with_an_identifier_like_name_carries_its_value() -> None:
    assert candidate_texts('API_TOKEN=Xy7#mQ2 name:=v x:y') == [
        ('API_TOKEN=Xy7#mQ2', 'Xy7#mQ2'),
        ('name:=v', 'v'),
        ('x:y', 'y'),
    ]


def test_candidate_without_a_value_after_the_separator_has_none() -> None:
    assert candidate_texts('NAME= 9x=y') == [('NAME=', None), ('9x=y', None)]


def test_candidates_are_value_objects() -> None:
    assert next(TextView('a=b').candidates()) == Candidate(piece=(0, 3), value=(2, 3))


# Linear time on hostile inputs

MEGABYTE = 1 << 20


@pytest.mark.parametrize(
    'unit',
    [
        'a',
        'a=',
        'x://',
        'k="a ',
        '[',
        '](',
        ';a',
        '@:',
        PLACEHOLDER,
        '(',
        '-a',
        '/a',
    ],
)
def test_every_scan_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    view = TextView(text)
    candidates = list(view.candidates())
    shaped = sum(view.is_value_shaped(start, end, min_length=1) for start, end in view.tokens)

    assert sum(end - start for start, end in view.tokens) <= len(text)
    assert len(candidates) <= len(text)
    assert shaped <= len(view.tokens)
    assert all(view.value_at(position)[1] <= len(text) for position in range(0, len(text), 4099))


# Properties

FRAGMENTS = [
    'a',
    'Z9',
    ' ',
    '\n',
    '"',
    "'",
    '`',
    '=',
    ':',
    ';',
    '&',
    '?',
    '#',
    '@',
    '/',
    '[',
    ']',
    '(',
    ')',
    '.',
    'https://',
    'password=',
    PLACEHOLDER,
    '[redacted token 12]',
]
hostile_texts = st.lists(st.sampled_from(FRAGMENTS), max_size=40).map(''.join)


def is_normal(intervals: list[Interval] | tuple[Interval, ...]) -> bool:
    if any(start >= end for start, end in intervals):
        return False
    return all(left_end <= right_start for (_, left_end), (right_start, _) in pairwise(intervals))


def covered(intervals: list[Interval] | tuple[Interval, ...]) -> set[int]:
    return {position for start, end in intervals for position in range(start, end)}


@given(hostile_texts)
def test_tokens_cover_every_character_outside_delimiters_and_placeholders(text: str) -> None:
    view = TextView(text)
    in_placeholder = covered(view.placeholders)
    expected = {
        position
        for position, character in enumerate(text)
        if not character.isspace() and character not in '`"\'' and position not in in_placeholder
    }

    assert is_normal(view.tokens)
    assert covered(view.tokens) == expected


@given(hostile_texts)
def test_tokens_are_maximal(text: str) -> None:
    view = TextView(text)
    inside = covered(view.tokens)

    for start, end in view.tokens:
        assert start - 1 not in inside
        assert end not in inside


@given(hostile_texts, st.data())
def test_values_never_overlap_a_placeholder(text: str, data: st.DataObject) -> None:
    view = TextView(text)
    position = data.draw(st.integers(0, len(text)))
    for parameters in (False, True):
        start, end = view.value_at(position, parameters=parameters)

        assert position <= start <= end <= len(text)
        assert not view.overlaps_placeholder(start, end)


@given(hostile_texts)
def test_urls_and_their_parts_lie_inside_tokens(text: str) -> None:
    view = TextView(text)
    in_tokens = covered(view.tokens)

    for url in view.urls:
        assert set(range(url.start, url.end)) <= in_tokens
        parts = [url.scheme, *url.path]
        parts += [part for part in (url.user, url.password, url.host, url.port, url.fragment) if part is not None]
        for parameter in (*url.query, *url.fragment_parameters):
            parts.append(parameter.name)
            if parameter.value is not None:
                parts.append(parameter.value)
        assert all(url.start <= start <= end <= url.end for start, end in parts)


@given(hostile_texts)
def test_candidates_never_touch_a_url_or_leave_their_token(text: str) -> None:
    view = TextView(text)
    in_tokens = covered(view.tokens)

    for candidate in view.candidates():
        assert set(range(*candidate.piece)) <= in_tokens
        assert find_url(text, *candidate.piece) is None
        if candidate.value is not None:
            assert candidate.piece[0] < candidate.value[0] < candidate.value[1] == candidate.piece[1]


@given(st.text(max_size=40))
def test_shannon_entropy_lies_between_zero_and_the_log_of_the_length(value: str) -> None:
    bits = shannon_entropy(value)

    assert bits >= 0.0
    assert bits <= math.log2(max(len(value), 1)) + 1e-9


@given(hostile_texts, st.data())
def test_strip_removes_at_most_one_character(text: str, data: st.DataObject) -> None:
    start = data.draw(st.integers(0, len(text)))
    end = data.draw(st.integers(start, len(text)))

    assert strip_trailing_mark(text, start, end) in {end, max(start, end - 1)}
