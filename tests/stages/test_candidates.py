"""Tests of the candidates of the whole-value rules: tokens split at Markdown links and assignments."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages import NamingWords
from secret_redactor.stages._candidates import Candidate
from secret_redactor.stages._candidates import TokenCandidates
from secret_redactor.stages._candidates import link_targets
from secret_redactor.stages._candidates import scored_form
from secret_redactor.stages._candidates import token_candidates
from secret_redactor.stages._text import TextView
from secret_redactor.stages._urls import find_url

PLACEHOLDER = '[redacted token 1]'
BUILTIN_WORDS = NamingWords.builtin()


def pieces(text: str, form: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> list[tuple[str, str | None]]:
    result: list[tuple[str, str | None]] = []
    for token in token_candidates(TextView(text, form), BUILTIN_WORDS):
        for candidate in token.pieces:
            value = None if candidate.value is None else text[candidate.value[0] : candidate.value[1]]
            result.append((text[candidate.piece[0] : candidate.piece[1]], value))
    return result


def wholes(text: str) -> list[str]:
    tokens = token_candidates(TextView(text), BUILTIN_WORDS)
    return [text[slice(*token.whole.piece)] for token in tokens if token.whole is not None]


def links(text: str) -> list[tuple[int, int]]:
    return sorted(link_targets(TextView(text)).items())


def test_candidates_are_the_scanned_tokens() -> None:
    assert pieces('one two `three`') == [('one', None), ('two', None), ('three', None)]


def test_a_piece_with_an_identifier_like_name_carries_its_value() -> None:
    assert pieces('API_TOKEN=Xy7#mQ2 name:=v x:y NAME= 9x=y') == [
        ('API_TOKEN=Xy7#mQ2', 'Xy7#mQ2'),
        ('name:=v', 'v'),
        ('x:y', 'y'),
        ('NAME=', None),
        ('9x=y', None),
    ]


def test_pieces_holding_a_url_are_no_candidates() -> None:
    assert pieces('LINK=https://example.com/x jdbc:mysql://example.org [label](https://example.com/x)') == [('label', None)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Host=db.example.com;Port=5432;Password=Xy7#mQ2;', ['db.example.com', '5432', 'Xy7#mQ2']),
        ('Server};Server=db;Pwd=Xy7#mQ2', ['Server}', 'db', 'Xy7#mQ2']),
        ('Source=db,1433;Initial Catalog=orders;User ID=app;Pwd=x', ['db,1433', 'Initial', 'orders', 'User', 'app', 'x']),
        ('cache.example.net:6380,password=Xy7#mQ2,ssl=True', ['6380', 'Xy7#mQ2', 'True']),
        ('Endpoint=sb://ns.example.net/;SharedAccessKeyName=Root;SharedAccessKey=ab+c/d=;', ['Root', 'ab+c/d=']),
        ('`Server=db;Uid=app;Pwd=Xy7&mQ2;`', ['db', 'app', 'Xy7&mQ2']),
        ('Server=db;Uid=app;Pwd=Xy7#mQ2;;', ['db', 'app', 'Xy7#mQ2;']),
        ('Server=db;Port=1;Note=a&b=c', ['db', '1', 'a', 'c']),
    ],
)
def test_a_connection_string_yields_each_parameter_value_alone(text: str, expected: list[str]) -> None:
    assert pieces(text) == [(value, None) for value in expected]
    assert wholes(text) == []


@pytest.mark.parametrize(
    'text',
    [
        'Xy7#mQ2;ab=cd',
        'a;b=c',
        'Xy7#;ab=c;de=f',
        'jdbc:sqlserver://db:1433;user=app;password=Xy7#mQ2',
        'list a,b=c',
    ],
)
def test_a_token_with_one_semicolon_parameter_and_no_name_at_its_start_is_no_connection_string(text: str) -> None:
    assert pieces(text) == [(token, None) for token in text.split() if '://' not in token]


def test_the_tokens_after_a_parameter_name_of_several_words_stay_in_the_connection_string() -> None:
    text = 'Data Source=db;Persist Security Info=False;User ID=app;Password=Xy7#mQ2 next=Xy7#mQ2;b=c'
    expected = ['Data', 'db', 'Persist', 'Security', 'False', 'User', 'app', 'Xy7#mQ2']

    assert pieces(text) == [(value, None) for value in expected] + [('next=Xy7#mQ2;b=c', 'Xy7#mQ2;b=c')]
    continued = ['Data', 'db', 'User', 'app', 'Xy7#mQ2']
    assert pieces('Data Source=db;User ID=app;Options=Xy7#mQ2') == [(value, None) for value in continued]


def test_a_name_of_three_words_carries_the_connection_string_to_the_token_after_it() -> None:
    expected = ['Data', 'db', 'Persist', 'Security', 'False', 'Xy7#mQ2']

    assert pieces('Data Source=db;Persist Security Info=False;Options=Xy7#mQ2') == [(value, None) for value in expected]


def test_parameters_inside_a_url_make_no_connection_string() -> None:
    assert pieces('LINK=https://example.com/p?a=1;b=2;token=Xy7#mQ2') == []


@pytest.mark.parametrize(
    'text',
    [
        f'{PLACEHOLDER}Password=Xy7#mQ2',
        f'Host=db;Port=1;Pwd=Xy7#mQ2{PLACEHOLDER}',
        f'Xy7#mQ2{PLACEHOLDER}Ab9#kL4',
        f'[Xy7#mQ2](a.md){PLACEHOLDER}',
        f'Xy7](mQ2{PLACEHOLDER}',
    ],
)
def test_a_token_that_a_placeholder_borders_gives_no_candidate(text: str) -> None:
    assert pieces(text) == []
    assert wholes(text) == []
    assert pieces(text.replace(PLACEHOLDER, f' {PLACEHOLDER} '))


def test_a_closed_token_still_carries_a_parameter_name_of_several_words_to_the_token_after_it() -> None:
    assert pieces(f'{PLACEHOLDER}Server=db;User ID=app') == [('app', None)]
    assert pieces(f'{PLACEHOLDER} ID=app') == [('ID=app', 'app')]


@pytest.mark.parametrize(
    'text',
    [
        f'Pass=abc;h {PLACEHOLDER} Source=Xy7#mQ2',
        f'Pass=abc;{PLACEHOLDER} Source=Xy7#mQ2',
        f'Pass=abc;h {PLACEHOLDER} Info Source=Xy7#mQ2',
        f'Pass=abc;h {PLACEHOLDER} {PLACEHOLDER} Source=Xy7#mQ2',
        f'Pass=abc;h So{PLACEHOLDER} Source=Xy7#mQ2',
        f'Pass=abc;h {PLACEHOLDER} Source=Xy7](mQ2',
        f'Server=db;Pass=abc;h {PLACEHOLDER}x Info Source=Xy7#mQ2;Port=1',
    ],
)
def test_the_token_that_would_hold_the_equals_sign_of_a_name_running_through_a_placeholder_gives_no_candidate(
    text: str,
) -> None:
    assert [piece for piece, _ in pieces(text) if 'Xy7' in piece] == []
    assert wholes(text) == []
    assert [piece for piece, _ in pieces(text.replace(PLACEHOLDER, 'lo')) if 'Xy7' in piece]


def test_a_token_that_ends_with_the_equals_sign_of_such_a_name_gives_no_candidate_either() -> None:
    assert pieces(f'Pass=abc;h {PLACEHOLDER} Source= next') == [('next', None)]
    assert pieces('Pass=abc;h lo Source= next')[-2:] == [('Source=', None), ('next', None)]


def test_the_ambiguity_outranks_a_name_carried_on_from_the_token_before() -> None:
    form = PlaceholderFormat('Redacted{kind}No{n}x')
    text = f'Pass=abc;h {form.render("token", 1)} Source=Xy7#mQ2'

    assert pieces(text, form) == []
    assert pieces(text)[-1] == ('Xy7#mQ2', None)


@pytest.mark.parametrize(
    'text',
    [
        f'Pass=abc;h {PLACEHOLDER} info Source=Xy7#mQ2',
        f'Pass=abc;h Data {PLACEHOLDER} Info Source=Xy7#mQ2',
        f'Pass=abc;User ID={PLACEHOLDER} Source=Xy7#mQ2',
        f'Pass=abc;h lo{PLACEHOLDER} Source=Xy7#mQ2',
        f'Pass=abc;h {PLACEHOLDER}, Source=Xy7#mQ2',
    ],
)
def test_a_name_that_cannot_go_on_behind_a_placeholder_leaves_the_token_after_it_as_it_reads(text: str) -> None:
    assert pieces(text)[-1] == ('Source=Xy7#mQ2', 'Xy7#mQ2')


def test_a_connection_string_without_a_placeholder_reads_as_before() -> None:
    assert pieces('Server=db;User ID=app;Password=Xy7#mQ2') == [('db', None), ('User', None), ('app', None), ('Xy7#mQ2', None)]


def test_a_token_of_two_parameters_otherwise_reads_as_one_assignment() -> None:
    assert pieces('Server=db;Note=Xy7#mQ2') == [('Server=db;Note=Xy7#mQ2', 'db;Note=Xy7#mQ2')]
    assert pieces('Xy7#;Pwd=mQ2') == [('Xy7#;Pwd=mQ2', None)]
    assert pieces('Xy7mQ2=ab;Note=c9') == [('Xy7mQ2=ab;Note=c9', 'ab;Note=c9')]
    assert pieces('Password=Xy7&ab=c9;Server=db') == [('Password=Xy7&ab=c9;Server=db', 'Xy7&ab=c9;Server=db')]
    assert pieces('password=Xy7;Ab=c9;data source=db')[:2] == [('password=Xy7;Ab=c9', 'Xy7;Ab=c9'), ('data', None)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Password=Xy7#mQ2;Server=db.example.com', ['Xy7#mQ2', 'db.example.com']),
        ('Pwd=Xy7#mQ2;data source=db.example.com', ['Xy7#mQ2', 'data', 'db.example.com']),
        ('password=Xy7#mQ2;HOST=db.example.com', ['Xy7#mQ2', 'db.example.com']),
        ('Server=db;Port=Xy7#mQ2', ['db', 'Xy7#mQ2']),
        ('AccountKey=ab+c/d=;EndpointSuffix=core.example.net', ['ab+c/d=', 'core.example.net']),
        ('server=db.example.com;port=3306;user id=app', ['db.example.com', '3306', 'user', 'app']),
    ],
)
def test_a_token_of_two_parameters_whose_second_is_a_documented_name_is_a_connection_string(
    text: str, expected: list[str]
) -> None:
    assert pieces(text) == [(value, None) for value in expected]


def test_a_lowercase_connection_string_with_documented_names_of_several_words_yields_each_value_alone() -> None:
    text = (
        'data source=db.example.com,1433;initial catalog=orders;user id=app;password=Xy7#mQ2;'
        'multipleactiveresultsets=True;application name=EntityFramework'
    )
    expected = ['data', 'db.example.com,1433', 'initial', 'orders', 'user', 'app', 'Xy7#mQ2', 'True', 'application']

    assert pieces(text) == [(value, None) for value in expected] + [('EntityFramework', None)]


def test_a_token_of_two_parameters_whose_second_names_a_secret_is_a_connection_string() -> None:
    assert pieces('Server=db;Pwd=Xy7#mQ2;') == [('db', None), ('Xy7#mQ2', None)]
    assert pieces('Host=db;SharedAccessKey=Xy7#mQ2') == [('db', None), ('Xy7#mQ2', None)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password=Xy7#mQ2;', [('password=Xy7#mQ2', 'Xy7#mQ2')]),
        (
            'host=db.example.com pwd=Xy7#mQ2; next',
            [('host=db.example.com', 'db.example.com'), ('pwd=Xy7#mQ2', 'Xy7#mQ2'), ('next', None)],
        ),
        ('user password=Xy7#mQ2;', [('user', None), ('password=Xy7#mQ2', 'Xy7#mQ2')]),
    ],
)
def test_a_password_parameter_of_its_own_token_leaves_the_closing_semicolon_out_of_its_piece_and_its_value(
    text: str, expected: list[tuple[str, str | None]]
) -> None:
    assert pieces(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('PWD=/srv/app;', [('PWD=/srv/app;', '/srv/app;')]),
        ('password=~/projects/site;', [('password=~/projects/site;', '~/projects/site;')]),
        ('PWD=/x1!y2;', [('PWD=/x1!y2', '/x1!y2')]),
    ],
)
def test_a_password_name_before_a_path_is_read_as_an_ordinary_assignment(
    text: str, expected: list[tuple[str, str | None]]
) -> None:
    assert pieces(text) == expected


def test_any_other_assignment_keeps_the_closing_semicolon_in_its_piece_and_its_value() -> None:
    assert pieces('NOTE=Xy7#mQ2;') == [('NOTE=Xy7#mQ2;', 'Xy7#mQ2;')]


def test_the_naming_words_given_tell_a_parameter_that_names_a_secret() -> None:
    words = NamingWords.builtin().merged(NamingWords(identifiers={'password': ['kennwort']}))
    tokens = list(token_candidates(TextView('Server=db;Kennwort=Xy7#mQ2'), words))

    assert [candidate.piece for token in tokens for candidate in token.pieces] == [(7, 9), (19, 26)]
    assert pieces('Server=db;Kennwort=Xy7#mQ2') == [('Server=db;Kennwort=Xy7#mQ2', 'db;Kennwort=Xy7#mQ2')]


def test_a_link_target_is_no_candidate() -> None:
    assert pieces('[label](docs/notes.md#part-2) (Xy7#mQ2)') == [('label', None), ('Xy7#mQ2)', None)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('[a b](c)', ['a', 'b']),
        ('![a b](c)', ['![a', 'b']),
        ('(see [a b](c))', ['see', 'a', 'b', ')']),
        ('[a b](c "Title")', ['a', 'b', 'Title', ')']),
        ('[a](b) [c](d)', ['a', 'c']),
        ('x [a](b)y', ['x', 'a', 'y']),
        ('[[a]](b)', ['[a]']),
    ],
)
def test_a_label_may_open_in_an_earlier_token(text: str, expected: list[str]) -> None:
    assert [piece for piece, _ in pieces(text)] == expected
    assert wholes(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('a](b)', ['a', 'b']),
        ('a](b', ['a', 'b']),
        ('[a](b', ['a', 'b']),
        ('[a\nb](c)', ['a', 'b', 'c']),
        ('a] [b](c', ['a]', 'b', 'c']),
        ('a](b(c)d)', ['a', 'b(c)d']),
        ('a](b(c)d', ['a', 'b(c)d']),
        ('a](b(c', ['a', 'b(c']),
    ],
)
def test_link_syntax_with_no_link_around_it_splits_and_keeps_the_whole_token(text: str, expected: list[str]) -> None:
    assert [piece for piece, _ in pieces(text)] == expected
    assert wholes(text) == [token[1:] if token[0] in '[(' else token for token in text.split() if '](' in token]


def test_the_whole_token_leaves_out_its_leading_bracket() -> None:
    assert wholes('[ab](cd') == ['ab](cd']
    assert wholes('(ab](cd') == ['ab](cd']


def test_a_placeholder_counts_as_the_opener_of_a_label() -> None:
    text = f'{PLACEHOLDER} more words](notes.md#part-2)'

    assert links(text) == [(text.index(']('), len(text) - 1)]
    assert [piece for piece, _ in pieces(text)] == ['more', 'words']


def test_link_targets_map_each_link_to_the_end_of_its_target() -> None:
    text = 'see [a (b)](c(d)e) and x](y)'

    assert links(text) == [(text.index(']('), text.index('e)') + 1)]


def test_a_placeholder_closes_a_target_open_before_it() -> None:
    text = f'[a](b?token={PLACEHOLDER} more'

    assert links(text) == [(2, text.index(PLACEHOLDER))]


def test_a_placeholder_opens_any_number_of_labels() -> None:
    text = f'{PLACEHOLDER} x](a) ([]y z](b)'

    assert links(text) == [(text.index('](a'), text.index('a)') + 1), (text.index('](b'), len(text) - 1)]


def test_candidates_are_value_objects() -> None:
    expected = TokenCandidates((0, 3), (Candidate((0, 3), (2, 3)),), None)

    assert next(token_candidates(TextView('a=b'), BUILTIN_WORDS)) == expected


def empty_values(text: str) -> list[tuple[str, bool]]:
    tokens = token_candidates(TextView(text), BUILTIN_WORDS)
    return [(text[slice(*candidate.piece)], candidate.empty_value) for token in tokens for candidate in token.pieces]


def test_a_piece_that_is_a_name_and_its_separator_alone_has_an_empty_value() -> None:
    assert empty_values('NAME= Name2: x:= a=b 9x= plain') == [
        ('NAME=', True),
        ('Name2:', True),
        ('x:=', True),
        ('a=b', False),
        ('9x=', False),
        ('plain', False),
    ]


def test_an_empty_value_records_where_its_name_ends() -> None:
    text = 'NAME= x:= Body1==). Pwd=; a=b'
    tokens = token_candidates(TextView(text), BUILTIN_WORDS)
    name_ends = [(text[slice(*candidate.piece)], candidate.name_end) for token in tokens for candidate in token.pieces]

    assert name_ends == [
        ('NAME=', text.index('=')),
        ('x:=', text.index(':')),
        ('Body1==).', text.index('==')),
        ('Pwd=', text.index('=;')),
        ('a=b', None),
    ]


def test_a_value_made_only_of_equals_signs_is_an_empty_value() -> None:
    assert empty_values('NAME== Body1== Body2=== a=b= x==y') == [
        ('NAME==', True),
        ('Body1==', True),
        ('Body2===', True),
        ('a=b=', False),
        ('x==y', False),
    ]
    assert pieces('Body1==') == [('Body1==', None)]


@pytest.mark.parametrize('piece', ['Body1==).', 'Body1=).', 'Body1==),', 'Body1==].', 'Body1==.)', 'NAME=).'])
def test_a_value_of_equals_signs_before_a_closer_and_a_mark_is_an_empty_value(piece: str) -> None:
    assert empty_values(f'use {piece} next') == [('use', False), (piece, True), ('next', False)]
    assert (piece, None) in pieces(f'use {piece} next')


def test_a_value_before_a_closer_and_a_mark_keeps_its_value() -> None:
    assert empty_values('use NAME=x). next') == [('use', False), ('NAME=x).', False), ('next', False)]
    assert ('NAME=x).', 'x).') in pieces('use NAME=x). next')


@pytest.mark.parametrize('piece', ['Body1===.,', 'Body1===))'])
def test_a_value_of_equals_signs_before_two_marks_or_two_closers_is_not_empty(piece: str) -> None:
    assert empty_values(f'use {piece} next') == [('use', False), (piece, False), ('next', False)]


@pytest.mark.parametrize(
    ('text', 'piece'),
    [('Pwd=;', 'Pwd='), ('Uid=sa; Pwd=;', 'Pwd='), ('set Pwd=; then', 'Pwd='), ('password=; x', 'password=')],
)
def test_a_password_parameter_whose_closing_semicolon_leaves_nothing_is_an_empty_value(text: str, piece: str) -> None:
    assert (piece, True) in empty_values(text)
    assert (piece, None) in pieces(text)


def test_a_parameter_value_of_a_connection_string_is_never_an_empty_assignment() -> None:
    assert empty_values('Server=db.example.com;Database=orders;Pwd=Abc12xyz=;') == [
        ('db.example.com', False),
        ('orders', False),
        ('Abc12xyz=', False),
    ]


@pytest.mark.parametrize(
    ('token', 'start', 'expected'),
    [
        ('(abcdef', 1, '(abcdef'),
        ('(abcdef)', 1, 'abcdef'),
        ('[abcdef],', 1, 'abcdef]'),
        ('[abcd](x)', 1, 'abcd'),
        ('[abc](x)', 1, '[abc'),
        ('(abc)', 1, '(abc)'),
        ('abcdef.', 0, 'abcdef'),
    ],
)
def test_the_scored_form_takes_back_a_leading_bracket_that_is_no_punctuation(token: str, start: int, expected: str) -> None:
    end = token.find('](') if '](' in token else len(token)
    form = scored_form(token, (0, len(token)), start, end, min_length=4)

    assert token[slice(*form)] == expected


MEGABYTE = 1 << 20


LOGGER = 'Northwind.Billing.Scheduler'


def test_a_time_and_a_level_that_open_a_token_between_bars_are_cut_out() -> None:
    assert pieces(f'08:15:02.014|ERROR|{LOGGER}|x1') == [(f'{LOGGER}|x1', None)]


def test_a_time_between_two_bars_splits_the_piece() -> None:
    assert pieces(f'ledger|{LOGGER}|08:15:02.014|x1') == [(f'ledger|{LOGGER}', None), ('x1', None)]


@pytest.mark.parametrize('level', ['trace', 'DEBUG', 'Info', 'WARN', 'warning', 'Error', 'fatal', 'CRITICAL'])
def test_a_level_name_and_its_bar_after_a_leading_time_are_cut_in_any_case(level: str) -> None:
    assert pieces(f'08:15:02.0141|{level}|x1') == [('x1', None)]


@pytest.mark.parametrize(
    ('word', 'value'),
    [
        ('ERR', None),
        ('WRN', None),
        ('NOTICE', None),
        ('Information', None),
        ('verbose', None),
        ('17', None),
        ('ERROR:', '|x1'),
    ],
)
def test_a_word_that_is_no_level_name_with_its_bar_stays_in_the_piece(word: str, value: str | None) -> None:
    assert pieces(f'08:15:02.0141|{word}|x1') == [(f'{word}|x1', value)]


def test_only_one_level_name_is_cut_after_a_leading_time() -> None:
    assert pieces('08:15:02.0141|INFO|INFO|x1') == [('INFO|x1', None)]


def test_a_level_after_a_time_that_does_not_open_the_piece_stays() -> None:
    assert pieces('ledger|08:15:02.014|ERROR|x1') == [('ledger', None), ('ERROR|x1', None)]


def test_a_level_after_an_empty_field_stays() -> None:
    assert pieces('08:15:02.014||ERROR|x1') == [('|ERROR|x1', None)]


def test_every_time_between_bars_is_cut() -> None:
    assert pieces('08:15:02.014|2026-12-22T08:15:03.000|x1') == [('x1', None)]


def test_the_end_of_a_link_label_is_cut_at_a_time_too() -> None:
    assert pieces('[x1|08:15:02.014](docs/a.md)') == [('x1', None)]


def test_a_time_that_no_bar_touches_is_not_cut() -> None:
    assert pieces('14:03:22') == [('14:03:22', None)]


def test_the_whole_token_of_link_syntax_with_no_link_keeps_its_time() -> None:
    token = '08:15:02.014|ERROR|x1](y2'

    assert pieces(token) == [('x1', None), ('y2', None)]
    assert wholes(token) == [token]


@pytest.mark.parametrize(
    'unit',
    [
        '[',
        '](',
        '[a](',
        '(',
        ')',
        '[](',
        PLACEHOLDER + '](',
        '[x](y)',
        '|',
        '0|',
        '00:00:00|',
        '00:00:00.0|ERROR|',
        '23:59:59|a|',
    ],
)
def test_the_candidate_scan_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    tokens = list(token_candidates(TextView(text), BUILTIN_WORDS))

    assert sum(len(token.pieces) for token in tokens) <= len(text)


UNITS = ['a', 'b', '1', '[', ']', '(', ')', '](', ' ', '\n', '=', ':', ';', 'pwd=', 'x://', PLACEHOLDER]
hostile_texts = st.lists(st.sampled_from(UNITS), max_size=30).map(''.join)


@given(hostile_texts)
def test_candidates_never_touch_a_url_or_leave_their_token(text: str) -> None:
    for token in token_candidates(TextView(text), BUILTIN_WORDS):
        start, end = token.token
        for candidate in (*token.pieces, *([token.whole] if token.whole else [])):
            assert start <= candidate.piece[0] < candidate.piece[1] <= end
            assert find_url(text, *candidate.piece) is None
            if candidate.value is not None:
                assert candidate.piece[0] < candidate.value[0] < candidate.value[1] == candidate.piece[1]
