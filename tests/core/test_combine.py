"""Tests of how the findings of a pipeline's steps combine into regions."""

import random
from collections.abc import Callable
from collections.abc import Iterator
from collections.abc import Sequence
from typing import Any
from typing import cast

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import _combine
from secret_redactor._combine import Pipeline
from secret_redactor._combine import Step
from secret_redactor._combine import confirm
from secret_redactor._combine import veto
from secret_redactor._combine import widen
from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import StageError
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import Keywords
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from secret_redactor.stages._text import TextView
from tests.helpers import CountingFakeStage
from tests.helpers import FakeStage
from tests.helpers import FormattedFakeStage
from tests.stages import unspaced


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


class TestWiden:
    @pytest.mark.parametrize('found', ['Xy7pQ2wR9zLm', 'Xy7pQ2wR9zLm)', 'pQ2w', 'R9zLm)'])
    @pytest.mark.parametrize(
        'text',
        [
            'export DB_PASSWORD=$(echo Xy7pQ2wR9zLm)',
            'OUT=$(docker login -u ci --password Xy7pQ2wR9zLm)',
            'see $(echo Xy7pQ2wR9zLm) and more',
            'X=$(echo Xy7pQ2wR9zLm)x',
            'X=$(curl -u admin:<your password> -d Xy7pQ2wR9zLm)',
        ],
    )
    def test_a_finding_inside_a_command_substitution_never_takes_its_closing_parenthesis(self, text: str, found: str) -> None:
        model = FakeStage('model', spans=[at(text, found)])

        assert regions([widen(model)], text) == [('Xy7pQ2wR9zLm', 'secret', ('model',))]

    def test_a_finding_that_runs_past_the_closing_parenthesis_keeps_the_rest(self) -> None:
        text = 'X=$(echo Xy7pQ2wR9zLm)Ab3 more'
        model = FakeStage('model', spans=[at(text, 'R9zLm)Ab3')])

        assert regions([widen(model)], text) == [
            ('Xy7pQ2wR9zLm', 'secret', ('model',)),
            ('Ab3', 'secret', ('model',)),
        ]

    @pytest.mark.parametrize(
        ('text', 'found'),
        [('see $(echo Xy7pQ2wR9zLm). Then more', 'R9zLm).'), ('X=$(echo Xy7pQ2wR9zLm)#% more', 'R9zLm)#%')],
    )
    def test_symbols_reported_past_the_closing_parenthesis_are_dropped(self, text: str, found: str) -> None:
        model = FakeStage('model', spans=[at(text, found)])

        assert regions([widen(model)], text) == [('Xy7pQ2wR9zLm', 'secret', ('model',))]

    @pytest.mark.parametrize('found', ['Xy7pQ2wR9zLm', 'Xy7pQ2wR9zLm)', 'pQ2w'])
    @pytest.mark.parametrize(
        'text',
        ['export DB_PASSWORD=(echo Xy7pQ2wR9zLm)', 'see (echo Xy7pQ2wR9zLm) and more', 'X=$(echo\nXy7pQ2wR9zLm)'],
    )
    def test_a_finding_inside_plain_parentheses_grows_over_the_closing_one(self, text: str, found: str) -> None:
        model = FakeStage('model', spans=[at(text, found)])

        assert regions([widen(model)], text) == [('Xy7pQ2wR9zLm)', 'secret', ('model',))]

    @pytest.mark.parametrize('found', ['Xy7pQ2wR9zLm', 'Xy7pQ2wR9zLm)', 'pQ2w'])
    @pytest.mark.parametrize('text', ['mysql -p$(echo Xy7pQ2wR9zLm) db', 'curl -H X-Key:a$(echo Xy7pQ2wR9zLm) x'])
    def test_a_finding_inside_a_substitution_glued_to_other_characters_grows_over_the_closing_one(
        self, text: str, found: str
    ) -> None:
        model = FakeStage('model', spans=[at(text, found)])

        assert regions([widen(model)], text) == [('Xy7pQ2wR9zLm)', 'secret', ('model',))]

    @pytest.mark.parametrize('found', ['Xy7pQ2wR9zLm', 'pQ2w', '$(Xy7pQ2wR9zLm)'])
    @pytest.mark.parametrize('text', ['X=$(Xy7pQ2wR9zLm) more', 'see $(Xy7pQ2wR9zLm) and more'])
    def test_a_finding_inside_a_substitution_of_one_token_grows_to_the_whole_of_it(self, text: str, found: str) -> None:
        model = FakeStage('model', spans=[at(text, found)])

        assert regions([widen(model)], text) == [('$(Xy7pQ2wR9zLm)', 'secret', ('model',))]

    def test_a_finding_that_opens_a_command_substitution_keeps_its_closing_parenthesis(self) -> None:
        text = 'X=$(echo Xy7pQ2wR9zLm) more'
        model = FakeStage('model', spans=[at(text, '$(echo Xy7pQ2wR9zLm)')])

        assert regions([widen(model)], text) == [('$(echo Xy7pQ2wR9zLm)', 'secret', ('model',))]

    def test_a_finding_on_part_of_a_component_grows_to_the_component(self) -> None:
        text = 'the password is p@ss.w0rd! now'
        model = FakeStage('model', spans=[at(text, 'ss.w0r')])

        assert regions([widen(model)], text) == [('p@ss.w0rd!', 'secret', ('model',))]

    def test_a_finding_on_part_of_a_value_grows_to_the_value_and_not_the_name(self) -> None:
        text = 'export TOKEN=ab=cd/ef'
        model = FakeStage('model', spans=[at(text, 'cd')])

        assert regions([widen(model)], text) == [('ab=cd/ef', 'secret', ('model',))]

    @pytest.mark.parametrize('text', ['conf = Xy7=kP9q', 'conf: Xy7=kP9q'])
    def test_a_value_that_is_a_token_of_its_own_splits_as_an_assignment(self, text: str) -> None:
        model = FakeStage('model', spans=[at(text, 'P9')])

        assert regions([widen(model)], text) == [('kP9q', 'secret', ('model',))]

    @pytest.mark.parametrize(
        ('text', 'grown'),
        [
            ('Server=db.example.com;Password=abc;Database=orders', 'abc'),
            ('TOKEN=abc&next=x', 'abc'),
            ('cache.example.net:6380,password=abc,ssl=True,abortConnect=False', 'abc'),
            ('REDIS=cache.example.net:6380,password=abc,ssl=True', 'abc'),
            ('127.0.0.1:6379,password=abc,ssl=False,abortConnect=False', 'abc'),
            ('DRIVER={ODBC Driver 18 for SQL Server};SERVER=db.example.com;UID=app;PWD=abc;Encrypt=yes;', 'abc'),
            ('tags=abc,ssl=True', 'abc'),
            ('tags=abc,flag=True', 'abc,flag=True'),
        ],
    )
    def test_a_value_ends_only_where_the_next_parameter_starts(self, text: str, grown: str) -> None:
        model = FakeStage('model', spans=[at(text, 'ab')])

        assert regions([widen(model)], text) == [(grown, 'secret', ('model',))]

    def test_a_finding_over_a_whole_url_comes_back_unchanged(self) -> None:
        text = 'see https://user:pw-12@db.example.com/app?x=1 now'
        url = 'https://user:pw-12@db.example.com/app?x=1'
        model = FakeStage('model', spans=[at(text, url)])

        assert regions([widen(model)], text) == [(url, 'secret', ('model',))]

    def test_a_finding_in_a_url_password_grows_only_to_the_password(self) -> None:
        text = 'see https://user:pw-12@db.example.com/app'
        model = FakeStage('model', spans=[at(text, 'w-1')])

        assert regions([widen(model)], text) == [('pw-12', 'secret', ('model',))]

    def test_a_finding_in_a_markdown_link_target_grows_only_to_the_target(self) -> None:
        text = 'see [label](target-value) now'
        model = FakeStage('model', spans=[at(text, 'get-val')])

        assert regions([widen(model)], text) == [('target-value', 'secret', ('model',))]

    def test_a_finding_in_a_markdown_link_label_grows_only_to_the_label(self) -> None:
        text = 'see [pass-word-9](https://example.com/docs) now'
        model = FakeStage('model', spans=[at(text, 'word')])

        assert regions([widen(model)], text) == [('pass-word-9', 'secret', ('model',))]

    def test_a_finding_in_a_url_inside_a_markdown_link_grows_only_to_its_component(self) -> None:
        text = 'see [docs](https://example.com/p?k=ab-12) now'
        model = FakeStage('model', spans=[at(text, 'b-1')])

        assert regions([widen(model)], text) == [('ab-12', 'secret', ('model',))]

    def test_growth_stops_at_a_placeholder(self) -> None:
        text = 'abc[redacted token 1]def'
        model = FakeStage('model', spans=[at(text, 'b')])

        assert regions([widen(model)], text) == [('abc', 'secret', ('model',))]

    def test_a_finding_on_whitespace_only_stays_as_it_is(self) -> None:
        text = 'ab   cd'
        model = FakeStage('model', spans=[Span(3, 4, Kind.SECRET)])

        assert regions([widen(model)], text) == [(' ', 'secret', ('model',))]

    def test_a_finding_on_a_separator_alone_grows_into_neither_neighbor(self) -> None:
        text = 'NAME=VALUE'
        model = FakeStage('model', spans=[at(text, '=')])

        assert regions([widen(model)], text) == [('=', 'secret', ('model',))]

    @pytest.mark.parametrize(
        ('text', 'found', 'grown'),
        [
            ('curl -u admin:p4ss https://api.example.com/v1', ':p4', ':p4ss'),
            ('see https://admin:p4ss@db.example.com/x', 's@', 'p4ss@'),
            ('export DB_PASSWORD=hunter2xyz', '=hunter', '=hunter2xyz'),
        ],
    )
    def test_a_finding_that_starts_or_ends_on_a_separator_takes_no_component_it_only_borders(
        self, text: str, found: str, grown: str
    ) -> None:
        model = FakeStage('model', spans=[at(text, found)])

        assert regions([widen(model)], text) == [(grown, 'secret', ('model',))]

    def test_grown_findings_are_clipped_against_placeholders_once_more(self, monkeypatch: pytest.MonkeyPatch) -> None:
        text = 'ab[redacted token 1]cd'

        def crossing(view: TextView) -> list[Interval]:
            return [(0, len(view.text))]

        monkeypatch.setattr(_combine, '_components', crossing)
        model = FakeStage('model', spans=[at(text, 'a')])

        assert regions([widen(model)], text) == [('ab', 'secret', ('model',)), ('cd', 'secret', ('model',))]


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


class TestConfiguration:
    def test_an_empty_pipeline_is_rejected(self) -> None:
        with pytest.raises(ConfigurationError, match='at least one step'):
            Pipeline([], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    @pytest.mark.parametrize(
        'build',
        [lambda: (step for step in [FakeStage('s')] if False), lambda: iter([])],
        ids=['generator', 'iterator'],
    )
    def test_an_empty_iterable_of_steps_is_rejected(self, build: Callable[[], Iterator[Step]]) -> None:
        with pytest.raises(ConfigurationError, match='at least one step'):
            Pipeline(cast(Any, build()), placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_a_non_empty_generator_of_steps_keeps_every_step(self) -> None:
        first, second = FakeStage('a'), FakeStage('b')

        steps = cast(Any, (step for step in [first, second]))

        pipeline = Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

        assert pipeline.steps == (first, second)
        assert pipeline.stages == (first, second)

    @pytest.mark.parametrize('value', [0, -3])
    def test_min_repeat_length_below_one_is_rejected(self, value: int) -> None:
        with pytest.raises(ConfigurationError, match='min_repeat_length'):
            Pipeline([FakeStage('s')], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=value)

    @pytest.mark.parametrize('letters', [1, 3], ids=['lower', 'higher'])
    def test_a_stage_cutting_fields_by_another_letter_count_than_the_pipeline_is_rejected(self, letters: int) -> None:
        with pytest.raises(ConfigurationError, match=r"stage 'keywords' cuts field names of another letter count"):
            Pipeline([Keywords(min_field_name_letters=letters)], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_stages_with_the_pipelines_letter_count_or_without_the_attribute_are_accepted(self) -> None:
        steps: list[Step] = [Keywords(min_field_name_letters=3), FakeStage('s')]

        Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4, min_field_name_letters=3)

    @pytest.mark.parametrize('value', [0, True, 2.0, '2'])
    def test_a_redactor_given_a_letter_count_that_is_no_integer_of_one_or_more_is_refused(self, value: object) -> None:
        with pytest.raises(ConfigurationError, match='min_field_name_letters must be an integer of 1 or more'):
            Redactor([FakeStage('s')], min_field_name_letters=cast(int, value))

    def test_a_redactor_and_its_rules_cut_by_the_same_letter_count(self) -> None:
        value = 'K' + synth.random_string(random.Random(20261226), synth.ALNUM, 16) + '7'
        text = f'username=bob&token={value}&sc=read'

        redactor = Redactor(default_rules(min_field_name_letters=3), min_field_name_letters=3)

        assert redactor.redact(text) == 'username=bob&token=[redacted token 1]'
        assert Redactor(default_rules()).redact(text) == 'username=bob&token=[redacted token 1]&sc=read'

    def test_rules_and_a_redactor_of_different_letter_counts_are_refused(self) -> None:
        with pytest.raises(ConfigurationError, match='another letter count'):
            Redactor(default_rules(min_field_name_letters=3))
        with pytest.raises(ConfigurationError, match='another letter count'):
            Redactor(default_rules(), min_field_name_letters=3)

    def test_the_same_stage_object_may_appear_in_several_places(self) -> None:
        stage = FakeStage('s')

        steps: list[Step] = [stage, widen(stage), confirm(FakeStage('t'), by=stage)]

        Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    @pytest.mark.parametrize(
        ('build', 'message'),
        [
            (lambda: [cast(Any, 'not a stage')], 'must be a stage or a combined step'),
            (lambda: [widen(cast(Any, 'not a stage'))], 'must be a stage or a combined step'),
            (lambda: [FakeStage('s'), FakeStage('s')], 'share the name'),
            (lambda: [veto(FakeStage('m'), by=cast(Any, widen(FakeStage('a'))))], 'must be a stage, not a combined step'),
            (lambda: [confirm(FakeStage('m'), by=cast(Any, 'x'))], 'must be a stage or a combined step'),
            (lambda: [FakeStage('allow', veto_only=True)], 'can only veto'),
            (lambda: [widen(FakeStage('allow', veto_only=True))], 'can only veto'),
            (lambda: [FormattedFakeStage('rule', PlaceholderFormat('<{kind} #{n}>'))], 'placeholder form'),
            (lambda: [veto(FakeStage('m'), by=FormattedFakeStage('a', PlaceholderFormat('<{kind} #{n}>')))], 'placeholder'),
        ],
    )
    def test_a_malformed_pipeline_is_rejected(self, build: Callable[[], Sequence[Step]], message: str) -> None:
        with pytest.raises(ConfigurationError, match=message):
            Pipeline(build(), placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    @pytest.mark.parametrize('place', ['step', 'by'])
    def test_a_stage_class_passed_without_parentheses_fails_at_the_first_call(self, place: str) -> None:
        """A class with a string `name` and a `detect` function passes the `Stage` check the docs name."""

        class Unbuilt:
            name = 'unbuilt'

            def detect(self, text: str) -> list[Span]:
                return [Span(0, len(text), Kind.SECRET)]

        stage = cast(Any, Unbuilt)
        steps: list[Step] = [stage] if place == 'step' else [veto(FakeStage('m'), by=stage)]
        pipeline = Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

        with pytest.raises(StageError, match="stage 'unbuilt' failed"):
            pipeline.combine('text')

    def test_a_stage_that_finds_cannot_also_veto(self) -> None:
        stage = FakeStage('s')

        with pytest.raises(ConfigurationError, match='both find secrets and veto'):
            Pipeline([stage, veto(FakeStage('m'), by=stage)], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)
        with pytest.raises(ConfigurationError, match='both find secrets and veto'):
            Pipeline([veto(FakeStage('m'), by=stage), stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_a_veto_only_stage_may_confirm_and_veto(self) -> None:
        allow = FakeStage('allow', veto_only=True)

        steps: list[Step] = [veto(FakeStage('m'), by=allow), confirm(FakeStage('n'), by=allow)]

        Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_a_stage_with_the_same_placeholder_form_is_accepted(self) -> None:
        form = PlaceholderFormat('<{kind} #{n}>')

        Pipeline([FormattedFakeStage('rule', form)], placeholder=form, min_repeat_length=4)

    @pytest.mark.parametrize(
        'build',
        [
            lambda: [Keywords()],
            lambda: [widen(Keywords())],
            lambda: [veto(FakeStage('m'), by=Keywords())],
            lambda: [confirm(FakeStage('m'), by=Keywords())],
        ],
        ids=['alone', 'inside widen', 'by of a veto', 'by of a confirm'],
    )
    def test_a_stage_counting_shorter_copies_than_the_pipeline_is_rejected(self, build: Callable[[], Sequence[Step]]) -> None:
        with pytest.raises(ConfigurationError, match=r"stage 'keywords'.*\b4\b.*\b5\b.*min_repeat_length"):
            Pipeline(build(), placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=5)

    @pytest.mark.parametrize(('stage_setting', 'setting'), [(5, 5), (6, 5), (4, 2)])
    def test_a_stage_counting_copies_from_the_same_length_or_longer_is_accepted(
        self, stage_setting: int, setting: int
    ) -> None:
        Pipeline([Keywords(min_repeat_length=stage_setting)], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=setting)

    @pytest.mark.parametrize('setting', [1, 4, 12])
    def test_a_stage_without_a_repeat_length_is_accepted_at_every_setting(self, setting: int) -> None:
        Pipeline([FakeStage('s')], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=setting)

    def test_the_repeat_length_of_any_stage_is_read_from_its_attribute(self) -> None:
        with pytest.raises(ConfigurationError, match="stage 'other'"):
            Pipeline([CountingFakeStage('other', 3)], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)
        Pipeline([CountingFakeStage('other', 4)], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    @pytest.mark.parametrize(
        'build',
        [
            lambda: [UrlCredentials(client_ports=['3307'])],
            lambda: [widen(UrlCredentials(client_ports=['3307']))],
            lambda: [veto(FakeStage('m'), by=Allowlist(client_ports=['3307']))],
        ],
        ids=['alone', 'inside widen', 'by of a veto'],
    )
    def test_a_stage_leaving_other_client_ports_than_the_pipeline_is_rejected(
        self, build: Callable[[], Sequence[Step]]
    ) -> None:
        with pytest.raises(ConfigurationError, match=r"stage '.*' leaves other client ports"):
            Pipeline(build(), placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_stages_with_the_pipelines_client_ports_or_without_the_attribute_are_accepted(self) -> None:
        steps: list[Step] = [UrlCredentials(client_ports={'3307'}), FakeStage('s')]

        Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4, client_ports=('3307',))

    @pytest.mark.parametrize('ports', [[], ['3307'], ['3306', '33060']], ids=['none', 'other', 'two'])
    def test_the_header_stage_reads_no_client_port_and_is_accepted_at_every_setting(self, ports: list[str]) -> None:
        """A header value is no client password, so the header stage holds no client ports a redactor checks."""
        text = 'mysql -p3307 -H "Authorization: Bearer site-challenge-7f3a"'

        redactor = Redactor([AuthHeaders()], client_ports=ports)

        assert redactor.redact(text) == 'mysql -p3307 -H "Authorization: Bearer [redacted token 1]"'

    @pytest.mark.parametrize(
        'build',
        [
            lambda: [UrlCredentials(password_option_clients=['oc login -p'])],
            lambda: [widen(UrlCredentials(password_option_clients=['oc login -p']))],
            lambda: [veto(FakeStage('m'), by=Allowlist(password_option_clients=['oc login -p']))],
        ],
        ids=['alone', 'inside widen', 'by of a veto'],
    )
    def test_a_stage_reading_other_password_option_clients_than_the_pipeline_is_rejected(
        self, build: Callable[[], Sequence[Step]]
    ) -> None:
        with pytest.raises(ConfigurationError, match=r"stage '.*' reads other password option clients"):
            Pipeline(build(), placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_stages_with_the_pipelines_password_option_clients_or_without_the_attribute_are_accepted(self) -> None:
        steps: list[Step] = [UrlCredentials(password_option_clients={'oc login -p'}), FakeStage('s')]

        Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4, password_option_clients=('oc login -p',))

    def test_the_header_stage_and_entropy_hold_no_password_option_clients(self) -> None:
        Redactor([AuthHeaders(), Entropy()], password_option_clients=[])

    @pytest.mark.parametrize(
        ('build', 'words'),
        [
            (lambda: [UrlCredentials(url_example_words=['changeit'])], 'URL example words'),
            (lambda: [widen(UrlCredentials(url_example_words=['changeit']))], 'URL example words'),
            (lambda: [veto(FakeStage('m'), by=Allowlist(url_example_words=['changeit']))], 'URL example words'),
            (lambda: [UrlCredentials(url_template_users=['dbuser'])], 'URL template users'),
            (lambda: [widen(UrlCredentials(url_template_users=['dbuser']))], 'URL template users'),
            (lambda: [veto(FakeStage('m'), by=Allowlist(url_template_users=['dbuser']))], 'URL template users'),
            (lambda: [UrlCredentials(url_template_passwords=['letmein'])], 'URL template passwords'),
            (lambda: [widen(UrlCredentials(url_template_passwords=['letmein']))], 'URL template passwords'),
            (lambda: [veto(FakeStage('m'), by=Allowlist(url_template_passwords=['letmein']))], 'URL template passwords'),
        ],
        ids=[
            f'{name} {place}'
            for name in ('words', 'users', 'passwords')
            for place in ('alone', 'inside widen', 'by of a veto')
        ],
    )
    def test_a_stage_leaving_other_url_examples_than_the_pipeline_is_rejected(
        self, build: Callable[[], Sequence[Step]], words: str
    ) -> None:
        with pytest.raises(ConfigurationError, match=rf"stage '.*' leaves other {words} than the redactor"):
            Pipeline(build(), placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_stages_with_the_pipelines_url_examples_or_without_the_attributes_are_accepted(self) -> None:
        steps: list[Step] = [
            UrlCredentials(url_example_words={'changeit'}, url_template_users={'dbuser'}, url_template_passwords={'letmein'}),
            veto(
                FakeStage('m'),
                by=Allowlist(
                    url_example_words=['changeit'], url_template_users=['dbuser'], url_template_passwords=['letmein']
                ),
            ),
            FakeStage('s'),
        ]

        Pipeline(
            steps,
            placeholder=DEFAULT_PLACEHOLDER,
            min_repeat_length=4,
            url_example_words=('changeit',),
            url_template_users=('dbuser',),
            url_template_passwords=('letmein',),
        )

    @pytest.mark.parametrize(
        'build',
        [
            lambda: [Keywords(mark_kind_words=['mytool'])],
            lambda: [widen(Keywords(mark_kind_words=['mytool']))],
            lambda: [veto(FakeStage('m'), by=Allowlist(mark_kind_words=['mytool']))],
        ],
        ids=['alone', 'inside widen', 'by of a veto'],
    )
    def test_a_stage_leaving_other_mark_kinds_than_the_pipeline_is_rejected(self, build: Callable[[], Sequence[Step]]) -> None:
        with pytest.raises(ConfigurationError, match=r"stage '.*' leaves other mark kinds"):
            Pipeline(build(), placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    def test_stages_with_the_pipelines_mark_kinds_or_without_the_attribute_are_accepted(self) -> None:
        steps: list[Step] = [Keywords(mark_kind_words={'MyTool'}), FakeStage('s')]

        Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4, mark_kind_words=('mytool',))

    @pytest.mark.parametrize(('ports', 'expected'), [(None, '-p[redacted secret 1]'), (['3307'], '[redacted secret 1]')])
    def test_the_widening_reads_the_client_ports_of_the_pipeline(self, ports: list[str] | None, expected: str) -> None:
        text = 'mysql -h db -p3307'
        model = FakeStage('model', spans=[Span(text.index('3307'), len(text), Kind.SECRET)])
        redactor = Redactor([widen(model)]) if ports is None else Redactor([widen(model)], client_ports=ports)

        assert redactor.redact(text) == 'mysql -h db ' + expected

    def test_combined_steps_describe_themselves(self) -> None:
        class Named:
            name = 'n'

            def detect(self, _text: str, /) -> list[Span]:
                return []

            def __repr__(self) -> str:
                return 'N'

        stage = Named()

        assert repr(veto(widen(stage), by=stage)) == 'veto(widen(N), by=N)'
        assert repr(confirm(stage, by=stage)) == 'confirm(N, by=N)'


class TestWidenInProseWithoutBlanks:
    """A widened finding on a value glued to prose written without blanks stops where the script changes."""

    @staticmethod
    def widened(text: str, found: str) -> str:
        return Redactor([widen(FakeStage('model', values={found: Kind.SECRET}))]).redact(text)

    def test_a_finding_on_a_value_glued_to_such_prose_grows_to_the_value_only(self) -> None:
        key = synth.random_string(random.Random(31), synth.ALNUM, 32)
        token = synth.random_string(random.Random(32), synth.ALNUM, 16)

        assert self.widened(f'{unspaced.KEY_IS}{key}{unspaced.DO_NOT_LEAK}', key) == (
            f'{unspaced.KEY_IS}[redacted secret 1]{unspaced.DO_NOT_LEAK}'
        )
        assert self.widened(f'{unspaced.TOKEN_TOPIC}{token}{unspaced.IS_POLITE}', token) == (
            f'{unspaced.TOKEN_TOPIC}[redacted secret 1]{unspaced.IS_POLITE}'
        )

    def test_a_finding_on_part_of_a_value_of_mixed_scripts_grows_to_that_part_only(self) -> None:
        """This is the stated cost: the letters of such a script inside a value split it into several components."""
        text = f'value Abc123{unspaced.TOKYO}xyz789Q end'

        assert self.widened(text, 'Abc123') == f'value [redacted secret 1]{unspaced.TOKYO}xyz789Q end'

    def test_a_finding_between_blanks_is_widened_as_before(self) -> None:
        value = synth.random_string(random.Random(33), synth.ALNUM, 40)

        assert self.widened(f'see {value} here', value) == 'see [redacted secret 1] here'
