"""Tests of how a widened step grows its findings to the components, values and substitutions they fall in."""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import _combine
from secret_redactor._combine import Pipeline
from secret_redactor._combine import Step
from secret_redactor._combine import widen
from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.stages._text import TextView
from tests.helpers import FakeStage
from tests.stages import unspaced


def regions(steps: list[Step], text: str, *, min_repeat_length: int = 4) -> list[tuple[str, str, tuple[str, ...]]]:
    pipeline = Pipeline(steps, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=min_repeat_length)
    return [(text[r.start : r.end], r.kind, r.stages) for r in pipeline.combine(text).regions]


def at(text: str, part: str, kind: str = Kind.SECRET, *, occurrence: int = 0) -> Span:
    start = -1
    for _ in range(occurrence + 1):
        start = text.index(part, start + 1)
    return Span(start, start + len(part), kind)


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
