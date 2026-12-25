"""Tests of `StandIn`: a stage reads a text that holds placeholders as written and with a stand-in word.

A fake stage stands in for the model, so these tests need no model files.
"""

import pytest

from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import StageError
from secret_redactor import StandIn
from secret_redactor import default_steps
from secret_redactor._stand_in import STAND_IN
from secret_redactor._stand_in import _marked
from secret_redactor._stand_in import _View
from tests.helpers import FakeStage

FORM = PlaceholderFormat('<<{kind}:{n}>>')
GLUED = 'Zq81' + 'kLmw0'
"""A made-up value glued to a placeholder, built at run time."""


def view_of(text: str) -> str:
    parts: list[str] = []
    position = 0
    for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text):
        parts += [text[position:start], STAND_IN]
        position = end
    return ''.join([*parts, text[position:]])


def find_in(reading: str, value: str) -> FakeStage:
    """Build a fake model that reports `value` only in one reading: `'written'` or `'stand-in'`.

    Returns:
        The fake model.
    """

    def find(text: str) -> list[Span]:
        if (STAND_IN in text) != (reading == 'stand-in') or value not in text:
            return []
        start = text.index(value)
        return [Span(start, start + len(value), Kind.SECRET)]

    return FakeStage('model', find=find)


def marked_parts(text: str) -> list[str]:
    placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    return [text[start:end] for start, end in _marked(text, placeholders)]


def test_a_text_without_a_placeholder_reaches_the_model_once_as_written() -> None:
    model = FakeStage('model', values={'x7Kp2qZr': Kind.SECRET})
    text = 'send x7Kp2qZr to the front desk'

    redaction = Redactor(default_steps(model)).redact_with_findings(text)

    assert model.calls == [text]
    assert redaction.text == 'send [redacted secret 1] to the front desk'


def test_a_text_with_a_placeholder_is_read_as_written_and_then_with_the_stand_in() -> None:
    model = FakeStage('model')
    text = 'DB_PASSWORD=[redacted password 1] DB_PORT=5432'

    Redactor(default_steps(model)).redact(text)

    assert model.calls == [text, f'DB_PASSWORD={STAND_IN} DB_PORT=5432']


def test_outside_the_tokens_a_placeholder_borders_only_the_stand_in_reading_counts() -> None:
    model = find_in('written', '5432')
    text = 'DB_PASSWORD=[redacted password 1] DB_PORT 5432'

    assert Redactor(default_steps(model)).redact(text) == text
    assert model.calls == [text, view_of(text)]


def test_inside_a_token_a_placeholder_borders_the_reading_as_written_counts() -> None:
    value = 'Ulip' + '8xQz'
    text = f'password={{[redacted password 1]&{value}}}'

    redacted = Redactor(default_steps(find_in('written', value))).redact(text)

    assert value not in redacted
    assert redacted.startswith('password={[redacted password 1]')


def test_inside_a_token_a_placeholder_borders_the_stand_in_reading_does_not_count() -> None:
    model = FakeStage('model', values={f'{STAND_IN}{GLUED}': Kind.SECRET})
    text = f'k=[redacted secret 1]{GLUED} tail'

    assert Redactor(default_steps(model)).redact(text) == text
    assert model.calls == [text, view_of(text)]


def test_a_finding_after_a_placeholder_keeps_its_offsets() -> None:
    model = FakeStage('model', values={'Ulip8xQz': Kind.PASSWORD})

    text = Redactor(default_steps(model)).redact('token [redacted token 1] then Ulip8xQz end')

    assert text == 'token [redacted token 1] then [redacted password 1] end'


def test_a_finding_on_the_stand_in_never_reaches_the_placeholder() -> None:
    model = FakeStage('model', values={STAND_IN: Kind.SECRET})
    text = 'token: [redacted token 1] and a word'

    redaction = Redactor(default_steps(model)).redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()
    assert model.calls == [text, view_of(text)]


@pytest.mark.parametrize(
    ('text', 'parts'),
    [
        ('[redacted token 1]', []),
        (' [redacted token 1]\t', []),
        ('[redacted token 1]x y', ['x']),
        ('y x[redacted token 1]', ['x']),
        ('[redacted token 1][redacted password 2]tail head', ['tail']),
        ('"[redacted token 1]" next', ['"', '"']),
        ('password={[redacted password 1]&Ab12} x', ['password={', '&Ab12}']),
        ('https://u:[redacted password 1]@db.example.com/x y', ['https://u:', '@db.example.com/x']),
        ('Pwd=[redacted password 1];Server=db.example.com other', ['Pwd=', ';Server=db.example.com']),
        ('a\t[redacted token 1]b\tc', ['b']),
        ('a\n[redacted token 1]b\nc', ['b']),
        ('x=[redacted token 1]\u00a0value', ['x=']),
    ],
)
def test_the_border_marks_the_characters_of_the_tokens_a_placeholder_borders(text: str, parts: list[str]) -> None:
    assert marked_parts(text) == parts


def test_the_stand_in_maps_back_over_the_whole_placeholder_and_its_edges_keep_their_offsets() -> None:
    text = 'ab [redacted token 1]cd'
    view = _View(text, [(3, 21)], STAND_IN)

    assert view.text == f'ab {STAND_IN}cd'
    assert view.back(Span(5, 12, Kind.SECRET)) == Span(3, 22, Kind.SECRET)
    assert view.back(Span(0, 2, Kind.SECRET)) == Span(0, 2, Kind.SECRET)
    assert view.back(Span(0, 6, Kind.SECRET)) == Span(0, 21, Kind.SECRET)
    assert view.back(Span(11, 13, Kind.SECRET)) == Span(21, 23, Kind.SECRET)
    assert view.back(Span(0, 3, Kind.SECRET)) == Span(0, 3, Kind.SECRET)
    assert view.back(Span(12, 13, Kind.SECRET)) == Span(22, 23, Kind.SECRET)


def test_a_span_over_a_value_glued_behind_a_stand_in_maps_onto_exactly_that_value() -> None:
    text = f'k=[redacted secret 1]{GLUED} tail'
    view = _View(text, [(2, 21)], STAND_IN)
    start = view.text.index(GLUED)

    back = view.back(Span(start, start + len(GLUED), Kind.SECRET))

    assert text[back.start : back.end] == GLUED


def test_only_placeholders_of_the_given_form_are_replaced_by_the_stand_in() -> None:
    model = FakeStage('model')
    stage = StandIn(model, placeholder=FORM)
    both = 'a <<password:1>> b [redacted token 1] c'
    default_only = 'a [redacted token 1] c'

    stage.detect(both)
    stage.detect(default_only)

    assert model.calls == [both, f'a {STAND_IN} b [redacted token 1] c', default_only]


def test_a_span_invalid_for_the_text_the_model_read_is_an_error_in_either_reading() -> None:
    text = 'a [redacted token 1] b'
    for_written = StandIn(FakeStage('model', spans=[Span(0, len(text), Kind.SECRET)]))
    past_the_end = StandIn(FakeStage('model', spans=[Span(0, len(text) + 1, Kind.SECRET)]))

    with pytest.raises(StageError):
        for_written.detect(text)
    with pytest.raises(StageError):
        past_the_end.detect(text)
    with pytest.raises(StageError):
        past_the_end.detect('no placeholder here')


def test_the_wrapper_keeps_the_wrapped_stage_name_and_its_placeholder_form() -> None:
    assert StandIn(FakeStage('model')).name == 'model'
    assert StandIn(FakeStage('model')).placeholder == DEFAULT_PLACEHOLDER
    assert StandIn(FakeStage('model'), placeholder=FORM).placeholder == FORM


def test_a_redactor_refuses_a_wrapper_of_another_placeholder_form() -> None:
    with pytest.raises(ConfigurationError, match='placeholder form'):
        Redactor([StandIn(FakeStage('model'), placeholder=FORM)])


def test_a_second_pass_reads_the_redacted_text_twice() -> None:
    model = FakeStage('model', values={'x7Kp2qZr': Kind.SECRET})
    redactor = Redactor([StandIn(model)])
    output = redactor.redact('send x7Kp2qZr now')

    redactor.redact(output)

    assert output == 'send [redacted secret 1] now'
    assert model.calls[-2:] == [output, view_of(output)]


@pytest.mark.parametrize(
    ('text', 'reading', 'covered'),
    [
        ('Pwd=[redacted password 1];Server=db.example.com other', 'written', '[redacted password 1];'),
        ('Pwd=[redacted password 1];Server=db.example.com other', 'written', '=[redacted password 1]'),
        ('see "[redacted password 1]" here', 'written', '"[redacted password 1]"'),
        ('see ([redacted password 1]) here', 'written', '([redacted password 1])'),
        ('a x=[redacted password 1] b', 'stand-in', f' x={STAND_IN}'),
    ],
)
def test_a_part_the_cut_leaves_without_a_letter_or_a_digit_is_dropped(text: str, reading: str, covered: str) -> None:
    model = find_in(reading, covered)

    assert Redactor([StandIn(model)]).redact(text) == text
    assert model.calls == [text, view_of(text)]


def test_a_span_the_cut_does_not_touch_is_kept_whole() -> None:
    model = find_in('written', '!?#$')

    assert Redactor([StandIn(model)]).redact('x=[redacted password 1]!?#$ tail') == (
        'x=[redacted password 1][redacted secret 1] tail'
    )


def test_an_invalid_span_fails_the_call_with_a_stage_error_naming_the_model() -> None:
    text = 'a [redacted token 1] b'
    redactor = Redactor([StandIn(FakeStage('model', spans=[Span(0, len(text), Kind.SECRET)]))])

    with pytest.raises(StageError) as raised:
        redactor.redact(text)

    assert raised.value.stage == 'model'
    assert isinstance(raised.value.__cause__, StageError)
