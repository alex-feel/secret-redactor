"""Tests of how a pipeline checks its steps and settings when it is built, and how combined steps describe themselves."""

import random
from collections.abc import Callable
from collections.abc import Iterator
from collections.abc import Sequence
from typing import Any
from typing import cast

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor._combine import Pipeline
from secret_redactor._combine import Step
from secret_redactor._combine import confirm
from secret_redactor._combine import veto
from secret_redactor._combine import widen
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
from tests.helpers import CountingFakeStage
from tests.helpers import FakeStage
from tests.helpers import FormattedFakeStage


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
