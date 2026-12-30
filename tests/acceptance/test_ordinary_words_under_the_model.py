"""Acceptance: ordinary lowercase words that only a model step reports inside a sentence are left as written.

The default steps drop a model finding of lowercase words inside a sentence, with a letter after it on
its line, no `=` on its line and no naming word on its line or the line before, the placeholders of the
redactor's own form set aside. Everything else reads
as before, and `keep_prose_findings=True` gives back the steps that replace every model finding.
"""

from collections.abc import Collection
from pathlib import Path

import pytest

import secret_redactor
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor import drop_prose
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages import Allowlist
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

NOTES = (
    'Да, так и есть. Можно держать несколько заметок рядом, '
    '\N{CYRILLIC SMALL LETTER U} каждой свой раздел. Чтобы дополнить нужную, '
    'напишите под последней записью в этом разделе: {phrase} которая уже есть в нём. '
    'Так будет видно, к какому разделу относится запись.'
)
"""A made-up chat answer with an either-or phrase of ordinary words in mid-sentence."""

N1_PHRASE = 'либо под новой, либо под старой,'
N2_PHRASE = 'либо под первой, либо под второй,'
OTHER_VALUE = 'Zx9#mQ2pLk7v'

AS_WRITTEN = [
    ('I set the router to purple tiger eats cold soup so you can join', ['purple tiger eats cold soup']),
    ('the wifi is purple tiger eats cold soup so you can join', ['purple tiger eats cold soup']),
    ('The password is below:\n\nI set it to purple tiger eats cold soup so you can join', ['purple tiger eats cold soup']),
    ('I set it to purple tiger so you can join\nthat is the password', ['purple tiger']),
    ('the monkey is purple tiger so join', ['purple tiger']),
    ('Я поставил синий трактор едет тихо чтобы все зашли', ['синий трактор едет тихо']),
    ('I set it to sunflower for now', ['sunflower']),
    ('use mxkq tbzr wplv hnds as the app code here', ['mxkq tbzr wplv hnds']),
    ('use mxkqtbzrwplvhnds as the app code here', ['mxkqtbzrwplvhnds']),
    ('I set it to purple \N{EM DASH} tiger so you can join', ['purple \N{EM DASH} tiger']),
    ('I set it to purple… tiger so you can join', ['purple… tiger']),
    ('wir nehmen große blaue und gehen', ['große blaue']),
    ('I planted sunflower seeds and sunflower again', ['sunflower']),
    ('the wlan is purple tiger eats cold soup so you can join', ['purple tiger eats cold soup']),
    ('use [redacted door code 1] and purple tiger so you can join', ['purple tiger']),
    ('I set it to [redacted secret 1] and purple tiger so you can join', ['purple tiger']),
    ('it is [redacted password 1]\nI set it to purple tiger so you can join', ['purple tiger']),
    ('use [redacted api key 1] and purple tiger so you can join', ['purple tiger']),
    ('I set it to purple tiger [redacted secret 1]', ['purple tiger']),
    ('the db_password is purple tiger so you can join', ['purple tiger']),
    ('the secret_key is purple tiger so you can join', ['purple tiger']),
    ('the wifiPassword is purple tiger so you can join', ['purple tiger']),
    ('the keys are purple tiger so you can join', ['purple tiger']),
    ('log in with admin:letmein and tell me', ['admin:letmein']),
    ('use correct.horse.battery when it asks you', ['correct.horse.battery']),
    ('I set it to purple tiger 42 times', ['purple tiger']),
    ('retries=3\nthen I set it to purple tiger so you can join', ['purple tiger']),
    ('I set it to purple tiger so you can join\r\nsee you', ['purple tiger']),
    ('The password is below:\r\n\r\nI set it to purple tiger so you can join\r\nsee you', ['purple tiger']),
    (NOTES.format(phrase=N1_PHRASE), [N1_PHRASE]),
    (NOTES.format(phrase=N2_PHRASE), [N2_PHRASE]),
]
"""Lines and the values the stand-in model reports on them, which the default steps leave as written."""

REPLACED = [
    ('I set the router to purple tiger eats cold soup', ['purple tiger eats cold soup']),
    ('I set the router to purple tiger eats cold soup.', ['purple tiger eats cold soup.']),
    ('I set the router to purple tiger   ', ['purple tiger']),
    ('the password is purple tiger eats cold soup so you can join', ['purple tiger eats cold soup']),
    ('I set it to purple tiger as the password today', ['purple tiger']),
    ('The password is below:\nI set it to purple tiger eats cold soup so you can join', ['purple tiger eats cold soup']),
    ('retry=3 and purple tiger eats cold soup so you can join', ['purple tiger eats cold soup']),
    ('Пароль от вайфая ниже.\nЯ поставил синий трактор едет тихо чтобы все зашли', ['синий трактор едет тихо']),
    ('Ключ ниже.\nи вот синий трактор и всё', ['синий трактор']),
    ('use the app code mxkq tbzr wplv hnds', ['mxkq tbzr wplv hnds']),
    ('I set it to Purple tiger eats so you can join', ['Purple tiger eats']),
    ('I set it to purple tiger 42 so you can join', ['purple tiger 42']),
    ('I set it to tundra-blanket-orbit so you can join', ['tundra-blanket-orbit']),
    ("we said don't stop again and left", ["don't stop"]),
    ('мы выбрали синий tractor и ушли', ['синий tractor']),
    ('set it to purple_tiger so you can join', ['purple_tiger']),
    ('I set it to purple\ntiger so you can join', ['purple\ntiger']),
    ('I typed pass123word for you', ['pass']),
    ('password: sunflower\n\nI planted sunflower seeds today', ['sunflower']),
    ('password: [redacted secret 1] and purple tiger so you can join', ['purple tiger']),
    ('the password is below\n[redacted secret 1] and purple tiger so you can join', ['purple tiger']),
    ('[redacted secret 1] retry=3 and purple tiger so you can join', ['purple tiger']),
    ('we lost the secret garden again today', ['secret garden']),
    ('the old token expired last week', ['token']),
    ('the wifi-password is purple tiger so you can join', ['purple tiger']),
    ('the API_KEY is purple tiger so you can join', ['purple tiger']),
    ('the PASSWORD is purple tiger so you can join', ['purple tiger']),
    ('I set it to purple tiger 42', ['purple tiger']),
    ('I set it to purple tiger\r\nsee you', ['purple tiger']),
    ('The password is below:\r\nI set it to purple tiger so you can join\r\nsee you', ['purple tiger']),
]
"""Lines and the values the stand-in model reports on them, which the default steps replace as before."""

BESIDE = [
    (
        f'use {OTHER_VALUE} and tell them purple tiger is ready now',
        'use [redacted secret 1] and tell them purple tiger is ready now',
        'use [redacted secret 1] and tell them [redacted secret 2] is ready now',
    ),
    (
        f'use {OTHER_VALUE}\nand tell them purple tiger is ready now',
        'use [redacted secret 1]\nand tell them purple tiger is ready now',
        'use [redacted secret 1]\nand tell them [redacted secret 2] is ready now',
    ),
]
"""Lines whose words the first pass leaves beside a new placeholder, the first pass, and the first pass with the switch on."""

OTHER_FORM = PlaceholderFormat('<<{kind}#{n}>>')


def model(values: list[str]) -> FakeStage:
    """Build a stand-in model stage that reports the values, and the other value of the lines, wherever they stand.

    Returns:
        The stage.
    """
    return FakeStage('model', values=dict.fromkeys([*values, OTHER_VALUE], Kind.SECRET))


def redact(
    text: str,
    values: list[str],
    *,
    keep_prose_findings: bool = False,
    naming_words: NamingWords | None = None,
    resource_words: Collection[str] = DEFAULT_RESOURCE_WORDS,
) -> str:
    """Redact a text with the default steps around a stand-in model stage that reports the values.

    Returns:
        The redacted text.
    """
    steps = default_steps(
        model(values),
        keep_prose_findings=keep_prose_findings,
        naming_words=naming_words,
        resource_words=resource_words,
    )
    return Redactor(steps).redact(text)


def ids(cases: list[tuple[str, list[str]]]) -> list[str]:
    """Name each case by the start of its line.

    Returns:
        One name per case.
    """
    return [text[:40] for text, _ in cases]


@pytest.mark.parametrize(('text', 'values'), AS_WRITTEN, ids=ids(AS_WRITTEN))
def test_ordinary_words_inside_a_sentence_with_no_naming_word_near_come_back_as_written(text: str, values: list[str]) -> None:
    assert redact(text, values) == text
    assert redact(text, values, keep_prose_findings=True) != text


@pytest.mark.parametrize(('text', 'values'), AS_WRITTEN, ids=ids(AS_WRITTEN))
def test_a_text_left_as_written_reads_the_same_on_a_second_pass(text: str, values: list[str]) -> None:
    redactor = Redactor(default_steps(model(values)))

    assert redactor.redact(redactor.redact(text)) == text


@pytest.mark.parametrize(('text', 'values'), REPLACED, ids=ids(REPLACED))
def test_other_model_findings_are_replaced_as_with_the_switch_on(text: str, values: list[str]) -> None:
    replaced = redact(text, values, keep_prose_findings=True)

    assert redact(text, values) == replaced
    assert not any(value in replaced for value in values)


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        ('I set the router to cold soup', 'cold soup', 'I set the router to [redacted secret 1]'),
        ('I set the router to cold soup.', 'cold soup.', 'I set the router to [redacted secret 1]'),
        ('I typed pass123word for you', 'pass', 'I typed [redacted secret 1] for you'),
        (
            'password: sunflower\n\nI planted sunflower seeds today',
            'sunflower',
            'password: [redacted secret 1]\n\nI planted [redacted secret 1] seeds today',
        ),
        (
            'password: [redacted secret 1] and purple tiger so you can join',
            'purple tiger',
            'password: [redacted secret 1] and [redacted secret 2] so you can join',
        ),
    ],
)
def test_a_replaced_finding_reads_as_before(text: str, value: str, expected: str) -> None:
    assert redact(text, [value]) == expected


def test_a_naming_word_of_the_deployment_keeps_the_finding() -> None:
    text = 'the wlan is purple tiger eats cold soup so you can join'
    wlan = NamingWords.builtin().merged(NamingWords(kinds={'password': ['wlan']}))

    assert redact(text, ['purple tiger eats cold soup'], naming_words=wlan) == (
        'the wlan is [redacted secret 1] so you can join'
    )


def test_a_bucket_name_of_plain_words_stays_as_written_without_the_resource_words() -> None:
    text = 'copy it to the bucket logs.archive and go'

    assert redact(text, ['logs.archive'], resource_words=[]) == text
    assert redact(text, ['logs.archive'], resource_words=[], keep_prose_findings=True) == (
        'copy it to the bucket [redacted secret 1] and go'
    )


@pytest.mark.parametrize(('text', 'first'), [(text, first) for text, first, _ in BESIDE])
def test_words_beside_a_new_placeholder_stay_as_written_on_a_second_and_a_third_pass(text: str, first: str) -> None:
    redactor = Redactor(default_steps(model(['purple tiger'])))
    once = redactor.redact(text)
    twice = redactor.redact(once)

    assert once == first
    assert twice == first
    assert redactor.redact(twice) == first


@pytest.mark.parametrize(
    'text',
    [
        'I set it to <<secret#1>> and purple tiger so you can join',
        'it is <<password#1>>\nI set it to purple tiger so you can join',
    ],
)
def test_a_placeholder_of_another_form_is_set_aside_in_a_redactor_of_that_form(text: str) -> None:
    redactor = Redactor(default_steps(model(['purple tiger']), placeholder=OTHER_FORM), placeholder=OTHER_FORM)

    assert redactor.redact(text) == text


def test_an_equals_sign_inside_a_placeholder_of_the_redactor_s_form_keeps_nothing() -> None:
    form = PlaceholderFormat('<<{kind}={n}>>')
    text = 'I set it to <<secret=1>> and purple tiger so you can join'
    redactor = Redactor(default_steps(model(['purple tiger']), placeholder=form), placeholder=form)

    assert redactor.redact(text) == text


def test_the_default_form_is_ordinary_text_in_a_redactor_of_another_form() -> None:
    text = 'I set it to [redacted secret 1] and purple tiger so you can join'
    redactor = Redactor(default_steps(model(['purple tiger']), placeholder=OTHER_FORM), placeholder=OTHER_FORM)

    assert redactor.redact(text) == 'I set it to [redacted secret 1] and <<secret#1>> so you can join'


@pytest.mark.parametrize(
    'text',
    [
        f'use {OTHER_VALUE}\n\nand tell them purple tiger is ready now',
        f'and tell them purple tiger is ready now\nuse {OTHER_VALUE}',
    ],
)
def test_words_out_of_reach_of_a_new_placeholder_stay_as_written_on_every_pass(text: str) -> None:
    redactor = Redactor(default_steps(model(['purple tiger'])))
    first = redactor.redact(text)
    second = redactor.redact(first)

    assert first == text.replace(OTHER_VALUE, '[redacted secret 1]')
    assert redactor.redact(second) == second == first
    assert 'purple tiger' not in redact(text, ['purple tiger'], keep_prose_findings=True)


@pytest.mark.parametrize(('text', 'replaced'), [(text, replaced) for text, _, replaced in BESIDE])
def test_with_the_switch_on_the_first_pass_replaces_the_words_beside_a_value(text: str, replaced: str) -> None:
    redactor = Redactor(default_steps(model(['purple tiger']), keep_prose_findings=True))

    assert redactor.redact(text) == replaced
    assert redactor.redact(replaced) == replaced


@pytest.mark.parametrize(('text', 'values'), AS_WRITTEN + REPLACED, ids=ids(AS_WRITTEN + REPLACED))
def test_the_switch_output_does_not_change_on_a_further_pass(text: str, values: list[str]) -> None:
    redactor = Redactor(default_steps(model(values), keep_prose_findings=True))
    once = redactor.redact(text)

    assert redactor.redact(once) == once


def test_the_step_is_a_public_name_of_the_package() -> None:
    assert 'drop_prose' in secret_redactor.__all__
    assert secret_redactor.drop_prose is drop_prose


@pytest.mark.parametrize(('text', 'values'), AS_WRITTEN + REPLACED, ids=ids(AS_WRITTEN + REPLACED))
def test_the_composed_pipeline_reads_as_the_default_steps(text: str, values: list[str]) -> None:
    stage = model(values)
    composed = Redactor([veto(drop_prose(widen(stage)), by=Allowlist()), *default_rules()])

    assert composed.redact(text) == Redactor(default_steps(stage)).redact(text)


@pytest.mark.model
def test_the_model_leaves_ordinary_words_of_a_chat_answer_as_written(model_dir: Path) -> None:
    answers = [NOTES.format(phrase=N1_PHRASE), NOTES.format(phrase=N2_PHRASE)]

    with Redactor.default(model_dir) as redactor:
        for answer in answers:
            redacted = redactor.redact(answer)
            assert redacted == answer
            assert redactor.redact(redacted) == answer
