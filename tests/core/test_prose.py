"""Tests of the prose test of model findings: the shape of ordinary words and the place they stand in."""

import pytest

from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor._prose import ProseFindings
from secret_redactor._prose import prose_words
from secret_redactor.stages import NamingWords


@pytest.mark.parametrize(
    ('value', 'words'),
    [
        ('sunflower', 1),
        ('purple tiger eats cold soup', 5),
        ('sunflower,', 1),
        ('admin:letmein', 2),
        ('correct.horse.battery', 3),
        ('purple, tiger; eats!? soup', 4),
        (' purple tiger ', 2),
        ('purple\ttiger', 2),
        ('purple… tiger', 2),
        ('purple \N{EM DASH} tiger \N{EN DASH} eats', 3),
        ('große blaue', 2),
        ('синий трактор едет тихо', 4),
    ],
)
def test_lowercase_words_of_one_script_joined_by_blanks_and_sentence_marks_are_prose(value: str, words: int) -> None:
    assert prose_words(value) == words


@pytest.mark.parametrize(
    'value',
    [
        'Purple tiger',
        'purple tiger 42',
        'tundra-blanket-orbit',
        "don't stop",
        'purple_tiger',
        'purple "tiger"',
        'purple (tiger)',
        'purple\ntiger',
        'purple\rtiger',
        'purple\N{NO-BREAK SPACE}tiger',
        'cafe\N{COMBINING ACUTE ACCENT} noir',
        '密码 tiger',
        'كلمة',
        'синий tractor',
        ', . ; :',
        '',
    ],
)
def test_any_other_character_a_capital_a_letter_without_case_or_two_scripts_make_no_prose(value: str) -> None:
    assert prose_words(value) == 0


@pytest.fixture
def prose() -> ProseFindings:
    return ProseFindings(NamingWords.builtin())


def dropped(prose: ProseFindings, text: str, *values: str, placeholders: list[tuple[int, int]] | None = None) -> list[str]:
    """Hand the first occurrence of each value to one call, with the placeholders of the default form when none are given.

    Returns:
        The values the call drops, in the order given.
    """
    if placeholders is None:
        placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    spans = [(text.index(value), text.index(value) + len(value)) for value in values]
    found = prose.dropped(text, spans, placeholders)
    return [value for value, span in zip(values, spans, strict=True) if span in found]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('I set it to purple tiger so you can join', 'purple tiger'),
        ('I set it to purple tiger 42 times', 'purple tiger'),
        ('the monkey is purple tiger so join', 'purple tiger'),
        ('the keys are purple tiger so join', 'purple tiger'),
        ('the db_password is purple tiger so join', 'purple tiger'),
        ('the secret_key is purple tiger so join', 'purple tiger'),
        ('the wifiPassword is purple tiger so join', 'purple tiger'),
        ('retries=3\nthen I set it to purple tiger so you can join', 'purple tiger'),
        ('The password is below:\n\nI set it to purple tiger so you can join', 'purple tiger'),
        ('The password is below:\nok\nI set it to purple tiger so you can join', 'purple tiger'),
        ('I set it to purple tiger so you can join\nthat is the password', 'purple tiger'),
        ('use [redacted door code 1] and purple tiger so you can join', 'purple tiger'),
        ('I set it to [redacted secret 1] and purple tiger so you can join', 'purple tiger'),
        ('it is [redacted password 1]\nI set it to purple tiger so you can join', 'purple tiger'),
        ('use [redacted api key 1] and purple tiger so you can join', 'purple tiger'),
        ('I set it to purple tiger so you can join [redacted secret 1]', 'purple tiger'),
        ('I set it to purple tiger so you can join\r\nsee you', 'purple tiger'),
        ('The password is below:\r\n\r\nI set it to purple tiger so you can join', 'purple tiger'),
        ('Я поставил синий трактор чтобы все зашли', 'синий трактор'),
    ],
)
def test_a_prose_finding_with_a_letter_after_it_and_no_equals_sign_or_naming_word_near_is_dropped(
    prose: ProseFindings, text: str, value: str
) -> None:
    assert dropped(prose, text, value) == [value]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('I set it to purple tiger', 'purple tiger'),
        ('I set it to purple tiger.', 'purple tiger'),
        ('I set it to purple tiger   ', 'purple tiger'),
        ('I set it to purple tiger 42', 'purple tiger'),
        ('I set it to purple tiger\r\nsee you', 'purple tiger'),
        ('retry=3 and purple tiger so you can join', 'purple tiger'),
        ('the password is purple tiger so you can join', 'purple tiger'),
        ('I set it to purple tiger as the password today', 'purple tiger'),
        ('we lost the secret garden again today', 'secret garden'),
        ('The password is below:\nI set it to purple tiger so you can join', 'purple tiger'),
        ('The password is below:\r\nI set it to purple tiger so you can join', 'purple tiger'),
        ('the wifi-password is purple tiger so join', 'purple tiger'),
        ('the API_KEY is purple tiger so join', 'purple tiger'),
        ('the ssh key is purple tiger so join', 'purple tiger'),
        ('Ключ ниже.\nи вот синий трактор и всё', 'синий трактор'),
        ('вот пароля синий трактор и всё', 'синий трактор'),
        ('password: [redacted secret 1] and purple tiger so you can join', 'purple tiger'),
        ('the password is below\n[redacted secret 1] and purple tiger so you can join', 'purple tiger'),
        ('[redacted secret 1] retry=3 and purple tiger so you can join', 'purple tiger'),
        ('I set it to Purple tiger so you can join', 'Purple tiger'),
    ],
)
def test_a_finding_that_is_no_prose_ends_its_line_or_has_an_equals_sign_or_naming_word_near_is_kept(
    prose: ProseFindings, text: str, value: str
) -> None:
    assert dropped(prose, text, value) == []


def test_a_deployment_s_own_naming_word_keeps_a_finding() -> None:
    text = 'the wlan is purple tiger so you can join'
    own = ProseFindings(NamingWords.builtin().merged(NamingWords(kinds={'password': ['wlan']})))

    assert dropped(ProseFindings(NamingWords.builtin()), text, 'purple tiger') == ['purple tiger']
    assert dropped(own, text, 'purple tiger') == []


@pytest.mark.parametrize(
    'text',
    [
        'I set it to <<password#1>> and purple tiger so you can join',
        'I set it to <<door code=1>> and purple tiger so you can join',
        'it is <<password#1>>\nI set it to purple tiger so you can join',
    ],
)
def test_a_naming_word_or_equals_sign_inside_a_given_placeholder_keeps_nothing(prose: ProseFindings, text: str) -> None:
    placeholder = (text.index('<<'), text.index('>>') + 2)

    assert dropped(prose, text, 'purple tiger', placeholders=[placeholder]) == ['purple tiger']
    assert dropped(prose, text, 'purple tiger', placeholders=[]) == []


def test_with_no_placeholders_given_the_text_is_read_as_written(prose: ProseFindings) -> None:
    text = 'I set it to [redacted secret 1] and purple tiger so you can join'

    assert dropped(prose, text, 'purple tiger', placeholders=[]) == []


def test_a_letter_after_the_finding_inside_a_placeholder_counts(prose: ProseFindings) -> None:
    text = 'I set it to purple tiger <<x>>'

    assert dropped(prose, text, 'purple tiger', placeholders=[(25, 30)]) == ['purple tiger']


def test_several_findings_of_several_lines_are_read_in_one_call(prose: ProseFindings) -> None:
    text = (
        'use purple tiger and green lion for now\n'
        'the password is cold soup and warm bread here\n'
        'then blue whale and red fox so\n'
        '\n'
        'last we take dark sky and Bright sun\n'
    )
    values = ('purple tiger', 'green lion', 'cold soup', 'warm bread', 'blue whale', 'red fox', 'dark sky', 'Bright sun')

    assert dropped(prose, text, *values) == ['purple tiger', 'green lion', 'dark sky']


def test_no_spans_drop_nothing(prose: ProseFindings) -> None:
    assert prose.dropped('I set it to purple tiger so you can join', [], []) == set()
