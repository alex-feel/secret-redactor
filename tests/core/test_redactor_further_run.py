"""Tests of the further run: the redactor runs its steps again when a run replaced a `;` a skipped token rested on.

It does so too when a run replaced an open `(`, `[` or `{` with an `=` after it on its line, which a
closer or comma set aside after a later value may have rested on, and when a run replaced a stretch
that starts in the name or sign of the next assignment after a list comma, or in a blank before that
name past the first, which the `,` was set aside for.

Every value is made up and built from parts at run time.
"""

import pytest

from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import PlaceholderFormat
from secret_redactor import Redaction
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor.errors import StageError
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages._closed_tokens import skip_semicolons
from tests.helpers import FakeStage
from tests.helpers import check_redaction

PH = '[redacted ' + 'password 1]'
Q1 = 'Rt5%kLm' + 'Np2;'
Q2 = 'Wz8&uVb' + 'Hq4!Ys'
Q4 = 'Jn6@rTy' + 'Bx5%Kc'
M1 = 'Rt5%k' + ';LmNp2'
W = '+' + 'Wz8&uVb' + 'Hq4Ys7'
SHORT = 'Zq9' + '!'
REDUCED = 'Pwd=' + Q1 + PH + ' Password=' + Q2 + ' Pwd=' + Q1 + ','
BOUND = ' '.join(f'k{i};[redacted password {i}] Password=v{i}' for i in (1, 2, 3))
NUMBERING = 'X Pwd=' + Q1 + PH + ' Password=' + Q2 + ' then Pass=' + Q4 + ' Pwd=' + Q1 + ','
KIND_TEXT = 'a' + SHORT + ' Pwd=' + Q1 + PH + ' Password=' + Q2 + ' Pwd=' + Q1 + ', ' + SHORT + ' end'
TOUCHED = 'Pwd=' + M1 + PH + ' Host=' + W + " Pwd='" + M1 + "' see postgres://app:" + M1 + W + ' end'


def password(number: int) -> str:
    return f'[redacted password {number}]'


def secret(number: int) -> str:
    return f'[redacted secret {number}]'


def placeholder_intervals(text: str) -> list[tuple[int, int]]:
    return [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]


def shape(redaction: Redaction) -> list[tuple[int, int, str, tuple[str, ...], str]]:
    return [(f.start, f.end, f.kind, f.stages, f.placeholder) for f in redaction.findings]


def assert_maps_back(redactor: Redactor, text: str, redaction: Redaction) -> None:
    """Writing each finding's placeholder over its input offsets rebuilds the text, and `find` agrees."""
    parts: list[str] = []
    position = 0
    for finding in redaction.findings:
        parts.extend((text[position : finding.start], finding.placeholder))
        position = finding.end
    parts.append(text[position:])
    assert ''.join(parts) == redaction.text
    assert redactor.find(text) == redaction.findings


def test_a_replaced_semicolon_starts_a_further_run_that_tests_the_skipped_token() -> None:
    probe = FakeStage('probe')
    redactor = Redactor([probe, PasswordShapes()])

    redaction = redactor.redact_with_findings(REDUCED)

    assert probe.calls == [REDUCED, 'Pwd=' + password(2) + PH + ' Password=' + Q2 + ' Pwd=' + password(2) + ',']
    assert redaction.text == 'Pwd=' + password(2) + PH + ' Password=' + password(3) + ' Pwd=' + password(2) + ','
    assert shape(redaction) == [
        (4, 15, 'password', (), password(2)),
        (46, 59, 'password', ('password-shapes',), password(3)),
        (64, 75, 'password', ('password-shapes',), password(2)),
    ]
    check_redaction(REDUCED, redaction)
    assert redactor.redact(redaction.text) == redaction.text
    assert_maps_back(redactor, REDUCED, redaction)


def test_a_further_run_reads_the_placeholder_form_the_redactor_writes() -> None:
    form = PlaceholderFormat('<{kind} no {n}>')
    own = '<password' + ' no 1>'
    text = 'Pwd=' + Q1 + own + ' Password=' + Q2 + ' Pwd=' + Q1 + ','
    probe = FakeStage('probe')
    redactor = Redactor([probe, PasswordShapes(placeholder=form)], placeholder=form)

    redaction = redactor.redact_with_findings(text)

    assert probe.calls == [text, 'Pwd=<password no 2>' + own + ' Password=' + Q2 + ' Pwd=<password no 2>,']
    assert redaction.text == 'Pwd=<password no 2>' + own + ' Password=<password no 3> Pwd=<password no 2>,'
    assert shape(redaction) == [
        (4, 15, 'password', (), '<password no 2>'),
        (40, 53, 'password', ('password-shapes',), '<password no 3>'),
        (58, 69, 'password', ('password-shapes',), '<password no 2>'),
    ]
    check_redaction(text, redaction, placeholder=form)
    assert redactor.redact(redaction.text) == redaction.text
    assert_maps_back(redactor, text, redaction)


def test_a_further_run_reads_a_word_like_placeholder_form() -> None:
    form = PlaceholderFormat('Redacted{kind}No{n}x')
    value = 'Rt5%kLm' + 'Np2;Ab'
    own = 'Redacted' + 'passwordNo1x'
    text = 'Pwd=' + value + ' ' + own + ' Password=' + Q2 + " Pwd='" + value + "'"
    probe = FakeStage('probe')
    redactor = Redactor([probe, PasswordShapes(placeholder=form)], placeholder=form)

    redaction = redactor.redact_with_findings(text)

    second = 'Redacted' + 'passwordNo2x'
    third = 'Redacted' + 'passwordNo3x'
    assert probe.calls == [text, 'Pwd=' + second + ' ' + own + ' Password=' + Q2 + " Pwd='" + second + "'"]
    assert redaction.text == 'Pwd=' + second + ' ' + own + ' Password=' + third + " Pwd='" + second + "'"
    assert shape(redaction) == [
        (4, 17, 'password', (), second),
        (48, 61, 'password', ('password-shapes',), third),
        (67, 80, 'password', ('password-shapes',), second),
    ]
    check_redaction(text, redaction, placeholder=form)
    assert redactor.redact(redaction.text) == redaction.text
    assert_maps_back(redactor, text, redaction)


NECESSARY_PROPERTY_CASES = {
    'no placeholder': (
        'Pwd=' + Q1 + ' Password=' + Q2 + ' Pwd=' + Q1 + ',',
        'Pwd=' + password(1) + '; Password=' + password(2) + ' Pwd=' + password(3) + ',',
        1,
    ),
    'a blank between the semicolon and the placeholder': (
        'Pwd=' + Q1 + ' ' + PH + ' Password=' + Q2 + ' Pwd=' + Q1 + ',',
        'Pwd=' + password(2) + '; ' + PH + ' Password=' + password(3) + ' Pwd=' + password(4) + ',',
        1,
    ),
    'no second occurrence': ('Pwd=' + Q1 + PH + ' Password=' + Q2, 'Pwd=' + Q1 + PH + ' Password=' + Q2, 1),
    'a second occurrence found without its semicolon': (
        'Pwd=' + Q1 + PH + ' Password=' + Q2 + ' Pwd=' + Q1,
        'Pwd=' + password(2) + ';' + PH + ' Password=' + Q2 + ' Pwd=' + password(2) + ';',
        1,
    ),
    'a lowercase name': (
        'Pwd=' + Q1 + PH + ' password=' + Q2 + ' Pwd=' + Q1 + ',',
        'Pwd=' + password(2) + PH + ' password=' + password(3) + ' Pwd=' + password(2) + ',',
        1,
    ),
    'a name and a colon': (
        'Pwd=' + Q1 + PH + ' Password: ' + Q2 + ' Pwd=' + Q1 + ',',
        'Pwd=' + password(2) + PH + ' Password: ' + password(3) + ' Pwd=' + password(2) + ',',
        1,
    ),
    'a name glued to the placeholder': (
        'Pwd=' + Q1 + PH + 'Password=' + Q2 + ' Pwd=' + Q1 + ',',
        'Pwd=' + password(2) + PH + 'Password=' + Q2 + ' Pwd=' + password(2) + ',',
        1,
    ),
    'a value the stage does not report': (
        'Pwd=' + Q1 + PH + ' Password=' + 'abcdefghijklm' + ' Pwd=' + Q1 + ',',
        'Pwd=' + password(2) + PH + ' Password=' + 'abcdefghijklm' + ' Pwd=' + password(2) + ',',
        2,
    ),
}
"""The reduced example with one property removed, today's one-call text, and how many runs the call makes."""


@pytest.mark.parametrize('case', sorted(NECESSARY_PROPERTY_CASES))
def test_a_text_that_lacks_one_property_of_the_shape_gives_the_text_of_one_run(case: str) -> None:
    text, expected, runs = NECESSARY_PROPERTY_CASES[case]
    probe = FakeStage('probe')
    redactor = Redactor([probe, PasswordShapes()])

    redaction = redactor.redact_with_findings(text)

    assert len(probe.calls) == runs
    assert redaction.text == expected
    check_redaction(text, redaction)
    assert_maps_back(redactor, text, redaction)


@pytest.mark.parametrize(
    ('word', 'text'),
    [
        ('Mo' + 'de', 'Pwd=' + 'Rt5%k;' + 'Mode' + PH + ' Password=' + Q2 + ' x'),
        ('Old', 'Pwd=' + 'Rt5%kLm;' + PH + ' Old Password=' + Q2 + ' x'),
    ],
)
def test_a_replacement_that_leaves_the_semicolon_starts_no_further_run(word: str, text: str) -> None:
    model = FakeStage('model', values={word: 'secret'})
    redactor = Redactor([model, PasswordShapes()])

    redaction = redactor.redact_with_findings(text)

    assert len(model.calls) == 1
    assert redaction.text == text.replace(word, secret(1))
    assert Q2 in redaction.text
    assert_maps_back(redactor, text, redaction)


def leftmost_trigger(text: str) -> list[Span]:
    found = skip_semicolons(text, placeholder_intervals(text))
    return [Span(found[0] - 1, found[0] + 1, 'secret')] if found else []


def test_a_call_makes_at_most_one_run_more_than_its_text_holds_semicolons() -> None:
    model = FakeStage('model', find=leftmost_trigger)
    redactor = Redactor([model])

    redaction = redactor.redact_with_findings(BOUND)

    assert len(model.calls) == 4
    assert redaction.text == ' '.join(f'k{secret(i)}{password(i)} Password=v{i}' for i in (1, 2, 3))
    check_redaction(BOUND, redaction)
    assert redactor.redact(redaction.text) == redaction.text
    assert_maps_back(Redactor([FakeStage('model', find=leftmost_trigger)]), BOUND, redaction)


def test_numbers_follow_the_first_occurrence_of_each_value_over_the_whole_call() -> None:
    redactor = Redactor([PasswordShapes()])

    redaction = redactor.redact_with_findings(NUMBERING)

    assert redaction.text == (
        'X Pwd=' + password(2) + PH + ' Password=' + password(3) + ' then Pass=' + password(4) + ' Pwd=' + password(2) + ','
    )
    check_redaction(NUMBERING, redaction)
    assert_maps_back(redactor, NUMBERING, redaction)


def short_value_by_run(text: str) -> list[Span]:
    """Report the short value where blanks surround it, and where it is glued only on a run with no trigger.

    Returns:
        The free occurrence as a password, and the glued one as a token on a run whose text holds no trigger.
    """
    spans: list[Span] = []
    free = text.find(' ' + SHORT + ' ')
    if free >= 0:
        spans.append(Span(free + 1, free + 1 + len(SHORT), 'password'))
    glued = text.find('a' + SHORT)
    if glued >= 0 and not skip_semicolons(text, placeholder_intervals(text)):
        spans.append(Span(glued + 1, glued + 1 + len(SHORT), 'token'))
    return spans


def test_a_value_a_further_run_finds_again_keeps_the_kind_and_placeholder_of_the_run_that_found_it_first() -> None:
    model = FakeStage('model', find=short_value_by_run)
    redactor = Redactor([model, PasswordShapes()])

    redaction = redactor.redact_with_findings(KIND_TEXT)

    assert len(model.calls) == 2
    assert redaction.text == (
        'a'
        + password(2)
        + ' Pwd='
        + password(3)
        + PH
        + ' Password='
        + password(4)
        + ' Pwd='
        + password(3)
        + ', '
        + password(2)
        + ' end'
    )
    assert shape(redaction)[0] == (1, 5, 'password', ('model',), password(2))
    assert shape(redaction)[-1] == (83, 87, 'password', ('model',), password(2))
    check_redaction(KIND_TEXT, redaction)


def fails_after_the_first_run(text: str) -> list[Span]:
    if text != REDUCED:
        raise RuntimeError('made-up failure')
    return []


def test_a_stage_that_fails_in_a_further_run_fails_the_whole_call() -> None:
    model = FakeStage('model', find=fails_after_the_first_run)
    redactor = Redactor([model, PasswordShapes()])

    with pytest.raises(StageError) as raised:
        redactor.redact_with_findings(REDUCED)

    assert raised.value.stage == 'model'
    assert len(model.calls) == 2


def test_a_copy_beside_a_value_an_earlier_run_replaced_is_judged_on_the_text_of_its_run() -> None:
    redactor = Redactor([PasswordShapes()])

    redaction = redactor.redact_with_findings(TOUCHED)

    assert redaction.text == (
        'Pwd='
        + password(2)
        + PH
        + ' Host='
        + password(3)
        + " Pwd='"
        + password(2)
        + "' see postgres://app:"
        + password(2)
        + password(3)
        + ' end'
    )
    assert shape(redaction) == [
        (4, 15, 'password', (), password(2)),
        (42, 56, 'password', ('password-shapes',), password(3)),
        (62, 73, 'password', ('password-shapes',), password(2)),
        (94, 105, 'password', (), password(2)),
        (105, 119, 'password', (), password(3)),
    ]
    assert TOUCHED[104].isdigit()
    check_redaction(TOUCHED, redaction)
    assert redactor.redact(redaction.text) == redaction.text
    assert_maps_back(redactor, TOUCHED, redaction)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        pytest.param('x = Wrap(key1, mode=fast)', 'Wrap(key1', id='round'),
        pytest.param('x = Wrap[key1, mode=fast]', 'Wrap[key1', id='square'),
        pytest.param('x = Wrap{key1, mode=fast}', 'Wrap{key1', id='curly'),
    ],
)
def test_a_replaced_open_bracket_with_an_equals_sign_after_it_on_its_line_starts_a_further_run(text: str, value: str) -> None:
    model = FakeStage('model', values={value: 'secret'})
    redactor = Redactor([model])

    redaction = redactor.redact_with_findings(text)

    assert len(model.calls) == 2
    assert redaction.text == text.replace(value, secret(1))
    check_redaction(text, redaction)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        pytest.param('x = key1) run(mode=fast', 'key1)', id='round'),
        pytest.param('x = key1] run[mode=fast', 'key1]', id='square'),
        pytest.param('x = key1} run{mode=fast', 'key1}', id='curly'),
    ],
)
def test_a_replaced_closer_without_its_opener_with_an_equals_sign_after_it_on_its_line_starts_a_further_run(
    text: str, value: str
) -> None:
    model = FakeStage('model', values={value: 'secret'})
    redactor = Redactor([model])

    redaction = redactor.redact_with_findings(text)

    assert len(model.calls) == 2
    assert redaction.text == text.replace(value, secret(1))
    check_redaction(text, redaction)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        pytest.param('x = Wrap(key1, fast)', 'Wrap(key1', id='no-equals-after-it'),
        pytest.param('x = Wrap(key1,\nmode=fast)', 'Wrap(key1', id='equals-on-the-next-line'),
        pytest.param('x = Wrap(key1) mode=fast', 'Wrap(key1)', id='opener-and-closer-in-the-value'),
        pytest.param('x = key1) fast', 'key1)', id='closer-alone-no-equals-after-it'),
        pytest.param('x = key1)\nrun(mode=fast', 'key1)', id='closer-alone-equals-on-the-next-line'),
    ],
)
def test_a_replaced_bracket_no_later_value_on_its_line_rests_on_starts_no_further_run(text: str, value: str) -> None:
    model = FakeStage('model', values={value: 'secret'})
    redactor = Redactor([model])

    redaction = redactor.redact_with_findings(text)

    assert len(model.calls) == 1
    assert redaction.text == text.replace(value, secret(1))


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        pytest.param('a=/srv/app, login=me', 'log', id='start-of-the-name'),
        pytest.param('a=/srv/app, login := me', 'log', id='start-of-the-name-before-colon-equals'),
        pytest.param('a=/srv/app, login=me', 'gin=', id='end-of-the-name-and-the-sign'),
    ],
)
def test_a_replaced_name_after_a_list_comma_starts_a_further_run(text: str, value: str) -> None:
    model = FakeStage('model', values={value: 'secret'})
    redactor = Redactor([model])

    redaction = redactor.redact_with_findings(text)

    assert len(model.calls) == 2
    assert redaction.text == text.replace(value, secret(1))
    check_redaction(text, redaction)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        pytest.param('a=/srv/app, login=me and more', 'more', id='a-stretch-elsewhere-on-the-line'),
        pytest.param('a=/srv/app , login=me', 'log', id='a-comma-no-value-is-glued-to'),
        pytest.param('a=/srv/app, login=me', ' log', id='a-stretch-from-the-first-blank'),
        pytest.param('a=/srv/app, login me', 'log', id='no-sign-after-the-name'),
    ],
)
def test_a_replaced_stretch_no_list_comma_rested_on_starts_no_further_run(text: str, value: str) -> None:
    model = FakeStage('model', values={value: 'secret'})
    redactor = Redactor([model])

    redaction = redactor.redact_with_findings(text)

    assert len(model.calls) == 1
    assert redaction.text == text.replace(value, secret(1))


def test_a_megabyte_whose_every_listed_name_is_replaced_takes_one_further_run() -> None:
    unit = 'login=me, password=pw, region=eu1\n'
    text = unit * ((1 << 20) // len(unit))
    model = FakeStage('model', values={'password': 'secret', 'region': 'secret'})
    redactor = Redactor([model])

    redaction = redactor.redact_with_findings(text)

    assert len(model.calls) == 2
    assert redactor.redact(redaction.text) == redaction.text
