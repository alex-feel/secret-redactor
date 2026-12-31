"""Tests of `drop_prose`, the step that drops the findings of a step that are ordinary words of a sentence."""

import time

from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import drop_prose
from secret_redactor import widen
from secret_redactor.stages import NamingWords
from tests.helpers import FakeStage


def test_a_prose_finding_is_dropped_and_one_of_a_specific_kind_on_the_same_text_is_kept() -> None:
    text = 'I set it to purple tiger and cold soup so you can join'
    stage = FakeStage('model', values={'purple tiger': Kind.SECRET, 'cold soup': Kind.PASSWORD})

    assert Redactor([drop_prose(widen(stage))]).redact(text) == (
        'I set it to purple tiger and [redacted password 1] so you can join'
    )


def test_a_finding_of_a_specific_kind_is_kept_where_a_prose_finding_on_the_same_span_is_dropped() -> None:
    text = 'I set it to cold soup so you can join'
    stage = FakeStage('model', values={'cold soup': Kind.SECRET}, spans=[Span(12, 21, Kind.PASSWORD)])

    assert Redactor([drop_prose(widen(stage))]).redact(text) == 'I set it to [redacted password 1] so you can join'


def test_the_widened_finding_is_tested_so_a_word_inside_a_longer_token_is_no_prose() -> None:
    text = 'I typed pass123word for you'
    stage = FakeStage('model', values={'pass': Kind.SECRET})

    assert Redactor([drop_prose(widen(stage))]).redact(text) == 'I typed [redacted secret 1] for you'
    assert Redactor([widen(drop_prose(stage))]).redact(text) == text


def test_a_kept_finding_keeps_its_copy_where_a_finding_would_be_dropped() -> None:
    text = 'password: sunflower\n\nI planted sunflower seeds today'
    stage = FakeStage('model', spans=[Span(10, 19, Kind.SECRET)])

    assert Redactor([drop_prose(widen(stage))]).redact(text) == (
        'password: [redacted secret 1]\n\nI planted [redacted secret 1] seeds today'
    )


def test_a_dropped_finding_makes_no_copy() -> None:
    text = 'I planted sunflower seeds and sunflower again'
    stage = FakeStage('model', spans=[Span(10, 19, Kind.SECRET)])

    assert Redactor([drop_prose(widen(stage))]).redact(text) == text


def test_the_given_naming_words_are_read() -> None:
    text = 'the wlan is purple tiger so you can join'
    stage = FakeStage('model', values={'purple tiger': Kind.SECRET})
    wlan = NamingWords.builtin().merged(NamingWords(kinds={'password': ['wlan']}))

    assert Redactor([drop_prose(widen(stage))]).redact(text) == text
    assert Redactor([drop_prose(widen(stage), naming_words=wlan)]).redact(text) == (
        'the wlan is [redacted secret 1] so you can join'
    )


def test_the_placeholders_of_the_run_are_set_aside() -> None:
    text = 'I set it to [redacted secret 1] and purple tiger so you can join'
    stage = FakeStage('model', values={'purple tiger': Kind.SECRET})

    assert Redactor([drop_prose(widen(stage))]).redact(text) == text


def test_the_placeholders_of_the_redactor_s_own_form_are_set_aside() -> None:
    form = PlaceholderFormat('<<{kind}#{n}>>')
    own = 'I set it to <<secret#1>> and purple tiger so you can join'
    default = 'I set it to [redacted secret 1] and purple tiger so you can join'
    stage = FakeStage('model', values={'purple tiger': Kind.SECRET})
    redactor = Redactor([drop_prose(widen(stage))], placeholder=form)

    assert redactor.redact(own) == own
    assert redactor.redact(default) == 'I set it to [redacted secret 1] and <<secret#1>> so you can join'


def test_the_step_shows_the_step_it_wraps() -> None:
    stage = FakeStage('model')

    assert repr(drop_prose(stage)) == f'drop_prose({stage!r})'


def seconds_to_drop(text: str, findings: int) -> float:
    """Find the prose findings of a text once.

    Returns:
        The seconds the reading took.
    """
    stage = FakeStage('model', values={'purple tiger': Kind.SECRET})
    redactor = Redactor([drop_prose(stage)])

    started = time.perf_counter()
    found = redactor.find(text)
    elapsed = time.perf_counter() - started

    assert found == ()
    assert text.count('purple tiger') == findings
    return elapsed


def test_many_findings_on_one_long_line_take_about_as_long_as_on_short_lines() -> None:
    findings = 487
    long_line = ' '.join(['we all said purple tiger so we go on now'] * findings) + ' and more'
    short_lines = ''.join(f'we all said purple tiger so we go on now {index}\n' for index in range(findings))

    one_line: list[float] = []
    many_lines: list[float] = []
    for _ in range(3):
        one_line.append(seconds_to_drop(long_line, findings))
        many_lines.append(seconds_to_drop(short_lines, findings))

    # Both texts hold the same findings. Reading each line once takes about as long on one line of
    # about 20,000 characters as on short lines, while reading the whole line again for each finding
    # takes more than a hundred times as long on the long line.
    assert min(one_line) < 5 * min(many_lines)
