"""Tests of how the findings of a pipeline's steps combine into regions: clipping, vetoes, confirmations, kinds, free
copies and the runs of the stages.
"""

from collections.abc import Iterator
from typing import Any
from typing import cast

import pytest

from secret_redactor._combine import Pipeline
from secret_redactor._combine import Step
from secret_redactor._combine import confirm
from secret_redactor._combine import veto
from secret_redactor._combine import widen
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import StageError
from tests.helpers import FakeStage


class DisplayedKind(str):
    """A kind word whose `str()` differs from its value, as in an enumeration that mixes `str` into `Enum`."""

    __slots__ = ()

    def __str__(self) -> str:
        return 'Kinds.API_KEY'


def regions(steps: list[Step], text: str, *, min_repeat_length: int = 4) -> list[tuple[str, str, tuple[str, ...]]]:
    pipeline = Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=min_repeat_length)
    return [(text[r.start : r.end], r.kind, r.stages) for r in pipeline.combine(text).regions]


def at(text: str, part: str, kind: str = Kind.SECRET, *, occurrence: int = 0) -> Span:
    start = -1
    for _ in range(occurrence + 1):
        start = text.index(part, start + 1)
    return Span(start, start + len(part), kind)


class TestClip:
    def test_a_span_over_a_placeholder_keeps_its_pieces_with_letters_or_digits(self) -> None:
        text = 'ab [redacted token 1] , cd'
        stage = FakeStage('s', spans=[Span(0, len(text), Kind.TOKEN)])

        assert regions([stage], text) == [('ab ', 'token', ('s',)), (' , cd', 'token', ('s',))]

    def test_a_cut_piece_without_letters_or_digits_is_dropped(self) -> None:
        text = 'ab [redacted token 1] ,; '
        stage = FakeStage('s', spans=[Span(0, len(text), Kind.TOKEN)])

        assert regions([stage], text) == [('ab ', 'token', ('s',))]

    def test_a_whole_span_without_letters_or_digits_is_kept(self) -> None:
        assert regions([FakeStage('s', spans=[Span(2, 5, Kind.SECRET)])], 'a !?% b') == [('!?%', 'secret', ('s',))]

    def test_a_span_inside_a_placeholder_vanishes(self) -> None:
        text = 'x [redacted password 2] y'
        stage = FakeStage('s', spans=[at(text, 'password')])

        assert regions([stage], text) == []


class TestVeto:
    def test_veto_cuts_the_vetoed_regions_and_drops_bare_residue(self) -> None:
        text = 'id=3f2a9c1d8e7b, more'
        model = FakeStage('model', spans=[Span(0, 16, Kind.SECRET)])
        allow = FakeStage('allow', spans=[at(text, '3f2a9c1d8e7b')])

        assert regions([veto(model, by=allow)], text) == [('id=', 'secret', ('model',))]

    def test_veto_touches_no_finding_of_another_step(self) -> None:
        text = 'value 3f2a9c1d8e7b end'
        model = FakeStage('model', spans=[at(text, '3f2a9c1d8e7b')])
        rule = FakeStage('rule', spans=[at(text, '3f2a9c1d8e7b', Kind.TOKEN)])
        allow = FakeStage('allow', spans=[at(text, '3f2a9c1d8e7b')])

        assert regions([veto(model, by=allow), rule], text) == [('3f2a9c1d8e7b', 'token', ('rule',))]

    def test_an_untouched_finding_without_letters_or_digits_survives_a_veto(self) -> None:
        text = 'a !?% b c'
        model = FakeStage('model', spans=[Span(2, 5, Kind.SECRET)])
        allow = FakeStage('allow', spans=[Span(8, 9, Kind.SECRET)])

        assert regions([veto(model, by=allow)], text) == [('!?%', 'secret', ('model',))]

    def test_two_vetoed_steps_do_not_protect_each_other(self) -> None:
        text = 'commit 3f2a9c1d8e7b'
        first = FakeStage('first', spans=[at(text, '3f2a9c1d8e7b')])
        second = FakeStage('second', spans=[at(text, '3f2a9c1d8e7b')])
        allow = FakeStage('allow', spans=[at(text, '3f2a9c1d8e7b')])

        assert regions([veto(first, by=allow), veto(second, by=allow)], text) == []

    def test_veto_removes_every_marked_character_beside_a_placeholder(self) -> None:
        text = '000000:[redacted password 1]'
        model = FakeStage('model', spans=[Span(0, 1, Kind.PASSWORD)])
        allow = FakeStage('allow', spans=[Span(6, 8, Kind.SECRET)])

        assert regions([veto(widen(model), by=allow)], text) == [('000000', 'password', ('model',))]


class TestConfirm:
    def test_confirm_keeps_findings_that_share_a_character_and_drops_the_rest(self) -> None:
        text = 'aaaa bbbb cccc'
        second = FakeStage('second', spans=[at(text, 'aaaa', Kind.PASSWORD), at(text, 'cccc', Kind.PASSWORD)])
        base = FakeStage('base', spans=[Span(3, 7, Kind.SECRET)])

        assert regions([confirm(second, by=base)], text) == [('aaaa', 'password', ('second',))]

    def test_touching_without_sharing_a_character_does_not_confirm(self) -> None:
        text = 'aaaabbbb'
        second = FakeStage('second', spans=[Span(0, 4, Kind.PASSWORD)])
        base = FakeStage('base', spans=[Span(4, 8, Kind.SECRET)])

        assert regions([confirm(second, by=base)], text) == []

    def test_a_marked_character_beside_a_placeholder_confirms(self) -> None:
        text = 'aaaa:[redacted password 1]'
        second = FakeStage('second', spans=[Span(0, 5, Kind.PASSWORD)])
        base = FakeStage('base', spans=[Span(4, 6, Kind.SECRET)])

        assert regions([confirm(second, by=base)], text) == [('aaaa:', 'password', ('second',))]

    def test_confirmation_nests_inside_a_veto(self) -> None:
        text = 'keep-me-1 drop-me-22'
        second = FakeStage('second', spans=[at(text, 'keep-me-1'), at(text, 'drop-me-22')])
        base = FakeStage('base', spans=[Span(0, len(text), Kind.SECRET)])
        allow = FakeStage('allow', spans=[at(text, 'drop-me-22')])

        assert regions([veto(confirm(second, by=base), by=allow)], text) == [('keep-me-1', 'secret', ('second',))]


class TestKinds:
    def test_a_specific_kind_beats_secret_whatever_the_order(self) -> None:
        text = 'value hunter-two-9'
        model = FakeStage('model', spans=[at(text, 'hunter-two-9')])
        rule = FakeStage('rule', spans=[at(text, 'two', Kind.PASSWORD)])

        assert regions([model, rule], text) == [('hunter-two-9', 'password', ('model', 'rule'))]

    def test_the_earliest_step_wins_between_specific_kinds(self) -> None:
        text = 'value hunter-two-9'
        first = FakeStage('first', spans=[at(text, 'two', Kind.TOKEN)])
        second = FakeStage('second', spans=[at(text, 'hunter-two-9', Kind.PASSWORD)])

        assert regions([first, second], text)[0][1] == 'token'

    @pytest.mark.parametrize(('shorter', 'longer'), [(Kind.API_KEY, Kind.PASSWORD), (Kind.PASSWORD, Kind.API_KEY)])
    @pytest.mark.parametrize('longer_first', [True, False])
    def test_within_one_step_the_longest_finding_wins_over_a_leftmost_one(
        self, shorter: Kind, longer: Kind, *, longer_first: bool
    ) -> None:
        text = 'value hunter-two-9'
        spans = [at(text, 'hunt', shorter), at(text, 'nter-two-9', longer)]
        stage = FakeStage('s', spans=spans[::-1] if longer_first else spans)

        assert regions([stage], text) == [('hunter-two-9', str(longer), ('s',))]

    @pytest.mark.parametrize(('left', 'right'), [(Kind.TOKEN, Kind.API_KEY), (Kind.API_KEY, Kind.TOKEN)])
    def test_within_one_step_the_leftmost_of_equally_long_findings_wins(self, left: Kind, right: Kind) -> None:
        text = 'value hunter-two-9'
        stage = FakeStage('s', spans=[at(text, 'nter-t', right), at(text, 'hunter', left)])

        assert regions([stage], text) == [('hunter-t', str(left), ('s',))]

    def test_identical_spans_of_different_kinds_resolve_the_same_in_any_order(self) -> None:
        text = 'value hunter-two-9'
        forward = FakeStage('s', spans=[at(text, 'hunter-two-9', Kind.TOKEN), at(text, 'hunter-two-9', Kind.API_KEY)])
        backward = FakeStage('s', spans=[at(text, 'hunter-two-9', Kind.API_KEY), at(text, 'hunter-two-9', Kind.TOKEN)])

        assert regions([forward], text) == regions([backward], text) == [('hunter-two-9', 'api key', ('s',))]

    def test_one_value_found_in_two_places_takes_one_kind_from_all_its_findings(self) -> None:
        text = 'a hunter-two-9 b hunter-two-9'
        first = FakeStage('first', spans=[at(text, 'hunter-two-9', Kind.SECRET)])
        second = FakeStage('second', spans=[at(text, 'hunter-two-9', Kind.PASSWORD, occurrence=1)])
        third = FakeStage('third', spans=[at(text, 'hunter-two-9', Kind.TOKEN, occurrence=1)])

        assert regions([first, second, third], text) == [
            ('hunter-two-9', 'password', ('first',)),
            ('hunter-two-9', 'password', ('second', 'third')),
        ]

    def test_a_kind_from_a_str_subclass_is_read_as_its_value(self) -> None:
        stage = FakeStage('s', spans=[Span(0, 3, DisplayedKind('api key'))])

        found = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4).combine('abc def').regions

        assert [(r.kind, type(r.kind)) for r in found] == [('api key', str)]

    def test_touching_findings_merge_into_one_region(self) -> None:
        text = 'abcdef'
        first = FakeStage('first', spans=[Span(0, 3, Kind.SECRET)])
        second = FakeStage('second', spans=[Span(3, 6, Kind.SECRET)])

        assert regions([second, first], text) == [('abcdef', 'secret', ('second', 'first'))]

    def test_a_region_lists_its_stages_in_run_order(self) -> None:
        text = 'value hunter-two-9'
        stages: list[Step] = [
            FakeStage(f's{index}', spans=[at(text, 'hunter')] if index in {1, 8} else []) for index in range(9)
        ]

        assert regions(stages, text) == [('hunter', 'secret', ('s1', 's8'))]
        assert regions(stages[::-1], text) == [('hunter', 'secret', ('s8', 's1'))]


class TestCopies:
    def test_a_free_copy_is_a_region_with_the_value_kind_and_no_stages(self) -> None:
        text = 'x hunter-two-9 y (hunter-two-9) z'
        stage = FakeStage('s', spans=[at(text, 'hunter-two-9', Kind.PASSWORD, occurrence=1)])

        assert regions([stage], text) == [('hunter-two-9', 'password', ()), ('hunter-two-9', 'password', ('s',))]

    def test_a_glued_copy_and_a_copy_in_a_placeholder_stay(self) -> None:
        text = 'pw abcd then xabcd abcdx 2abcd _abcd [redacted abcd 1] abcd'
        stage = FakeStage('s', spans=[at(text, 'abcd', Kind.PASSWORD)])

        found = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4).combine(text).regions

        underscore = text.index('_abcd') + 1
        assert [(r.start, r.end) for r in found] == [(3, 7), (underscore, underscore + 4), (len(text) - 4, len(text))]

    def test_a_copy_glued_to_the_first_character_of_the_text_stays(self) -> None:
        text = 'xabcd pw abcd'
        stage = FakeStage('s', spans=[at(text, 'abcd', Kind.PASSWORD, occurrence=1)])

        assert regions([stage], text) == [('abcd', 'password', ('s',))]

    def test_a_copy_right_after_a_placeholder_is_taken(self) -> None:
        text = 'pw abcd, [redacted token 1]abcd and abcd!abcd'
        stage = FakeStage('s', spans=[at(text, 'abcd', Kind.PASSWORD, occurrence=2)])

        assert regions([stage], text) == [
            ('abcd', 'password', ()),
            ('abcd', 'password', ()),
            ('abcd', 'password', ('s',)),
            ('abcd', 'password', ()),
        ]

    def test_a_copy_overlapping_a_found_region_is_left_out(self) -> None:
        text = 'aa-aa-aa found'
        stage = FakeStage('s', spans=[Span(0, 5, Kind.PASSWORD)])

        assert regions([stage], text) == [('aa-aa', 'password', ('s',))]

    def test_longer_values_take_their_copies_first(self) -> None:
        text = 'k1 long-value-77 k2 value-77 again: long-value-77 and value-77'
        stage = FakeStage(
            's', spans=[at(text, 'long-value-77', Kind.TOKEN), at(text, 'value-77', Kind.PASSWORD, occurrence=1)]
        )

        assert regions([stage], text) == [
            ('long-value-77', 'token', ('s',)),
            ('value-77', 'password', ('s',)),
            ('long-value-77', 'token', ()),
            ('value-77', 'password', ()),
        ]

    def test_overlapping_occurrences_yield_non_overlapping_copies(self) -> None:
        text = 'a-a-a x a-a'
        stage = FakeStage('s', spans=[Span(8, 11, Kind.PASSWORD)])

        found = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=3).combine(text).regions

        assert [(r.start, r.end, r.stages) for r in found] == [(0, 3, ()), (8, 11, ('s',))]

    def test_copies_of_a_value_shorter_than_the_setting_stay(self) -> None:
        text = 'pin 123 and 123'
        stage = FakeStage('s', spans=[Span(4, 7, Kind.PASSWORD)])

        assert regions([stage], text) == [('123', 'password', ('s',))]
        assert regions([stage], text, min_repeat_length=3) == [('123', 'password', ('s',)), ('123', 'password', ())]


class TestRuns:
    def test_a_stage_used_in_several_places_runs_once_per_call(self) -> None:
        base = FakeStage('base', values={'abc': Kind.SECRET})
        second = FakeStage('second', values={'abc': Kind.PASSWORD})
        pipeline = Pipeline(
            [veto(widen(base), by=FakeStage('allow')), confirm(second, by=base), base],
            placeholder=DEFAULT_PLACEHOLDER,
            min_repeat_length=4,
        )

        pipeline.combine('x abc')

        assert base.calls == ['x abc']
        assert [stage.name for stage in pipeline.stages] == ['base', 'allow', 'second']

    def test_a_lazily_failing_stage_fails_the_call(self) -> None:
        def lazy(text: str) -> Iterator[Span]:
            yield Span(0, 1, Kind.SECRET)
            raise ValueError(text)

        with pytest.raises(StageError, match="stage 'lazy' failed: it raised ValueError") as raised:
            regions([FakeStage('lazy', find=lazy)], 'some text')
        assert isinstance(raised.value.__cause__, ValueError)

    @pytest.mark.parametrize(
        'span',
        [
            (0, 1, 'secret'),
            Span(True, 2, Kind.SECRET),
            Span(cast(Any, 0.0), 2, Kind.SECRET),
            Span(2, 2, Kind.SECRET),
            Span(3, 2, Kind.SECRET),
            Span(-1, 2, Kind.SECRET),
            Span(0, 10, Kind.SECRET),
            Span(0, 2, 'Password'),
            Span(0, 2, 'api  key'),
            Span(0, 2, 'key2'),
            Span(0, 2, cast(Any, 7)),
        ],
    )
    def test_an_invalid_span_fails_the_call_without_quoting_the_text(self, span: object) -> None:
        stage = FakeStage('bad', find=lambda _text: cast(Any, [span]))

        with pytest.raises(StageError) as raised:
            regions([stage], 'secret!!')

        assert raised.value.stage == 'bad'
        assert raised.value.__cause__ is None
        assert 'secret!!' not in str(raised.value)
