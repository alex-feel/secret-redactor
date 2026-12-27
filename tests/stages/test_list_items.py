"""Tests of the reading of the items of a command written as a list of quoted strings."""

import pytest

from secret_redactor.stages._list_items import ListItem
from secret_redactor.stages._list_items import is_option_item
from secret_redactor.stages._list_items import list_items


def test_quoted_strings_bare_names_and_attributes_are_items_up_to_the_closing_bracket() -> None:
    text = '["redis-cli", \'-h\', host, cfg.port, "pa\\"ss"]'

    items, stop = list_items(text, 1)

    assert [(item.text, item.whole) for item in items] == [
        ('redis-cli', True),
        ('-h', True),
        ('host', False),
        ('cfg.port', False),
        ('pa\\"ss', True),
    ]
    assert items[0] == ListItem('redis-cli', 2, 11, whole=True)
    assert text[stop] == ']'


def test_a_comma_with_line_breaks_around_it_stands_between_two_items() -> None:
    text = '[\n  "redis-cli"\r\n  ,\n  "-a",\n  "x"\n]'

    items, _ = list_items(text, text.index('"'))

    assert [item.text for item in items] == ['redis-cli', '-a', 'x']


def test_the_reading_stops_at_a_plus_and_a_string_before_it_is_not_whole() -> None:
    text = '["redis-cli", "-a", "pass_" + suffix]'

    items, stop = list_items(text, 1)

    assert [(item.text, item.whole) for item in items] == [('redis-cli', True), ('-a', True), ('pass_', False)]
    assert text[stop:].startswith(' +')


@pytest.mark.parametrize(
    ('text', 'whole'),
    [('["x"]', True), ('["x" ]', True), ('["x")', True), ('["x",', True), ('["x"\n', True), ('["x"  # note\n', False)],
    ids=['bracket', 'blank and bracket', 'parenthesis', 'comma', 'line end', 'comment'],
)
def test_a_quoted_string_is_whole_when_a_comma_a_closer_or_its_line_end_follows(text: str, whole: bool) -> None:
    items, _ = list_items(text, 1)

    assert [item.whole for item in items] == [whole]


def test_no_item_where_the_list_opens_on_something_else() -> None:
    assert list_items('[- x]', 1) == ([], 1)


@pytest.mark.parametrize(('item', 'expected'), [('-a', True), ('--pass', True), ('--', False), ('x', False)])
def test_an_option_item_opens_with_a_dash_and_is_no_bare_double_dash(item: str, expected: bool) -> None:
    assert is_option_item(item) is expected
