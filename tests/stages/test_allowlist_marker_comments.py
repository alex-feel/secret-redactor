"""Tests of the hex id the allowlist marks in a marker comment, `<!-- label:id -->`."""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import TokenShape
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

ID32 = hex_value(31, 32)
ID64 = hex_value(64, 64)
OTHER32 = hex_value(32, 32)
UUID = '-'.join((OTHER32[:8], OTHER32[8:12], OTHER32[12:16], OTHER32[16:20], OTHER32[20:]))


def marks_over(text: str, value: str, stage: Allowlist | None = None) -> list[tuple[str, str]]:
    """Return what the allowlist marks over the first occurrence of a value in a text."""
    start = text.index(value)
    end = start + len(value)
    return [
        (text[span.start : span.end], span.kind)
        for span in (stage or Allowlist()).detect(text)
        if span.start < end and start < span.end
    ]


def value_is_unmarked(text: str, value: str, stage: Allowlist | None = None) -> bool:
    start = text.index(value)
    return marked_characters(text, stage or Allowlist()).isdisjoint(range(start, start + len(value)))


def rules_report_nothing(text: str) -> bool:
    return Redactor(default_rules()).redact_with_findings(text).findings == ()


class TestTheValueIsMarked:
    @pytest.mark.parametrize(
        'value',
        [ID32, ID64, ID32.upper(), ID64.upper(), ''.join(c.upper() if i % 2 else c for i, c in enumerate(ID32))],
        ids=['32 digits', '64 digits', 'uppercase 32', 'uppercase 64', 'mixed case'],
    )
    def test_the_value_alone_is_marked(self, value: str) -> None:
        assert marked(f'<!-- review-state:{value} -->') == [(value, 'hex id')]

    @pytest.mark.parametrize(
        'template',
        [
            '<!--\treview-state:{v}\t-->',
            '<!--   review-state:{v} \t -->',
            'Built from: [{c}](https://git.example.com/team/app/commit/{c})\n\n<!-- review-state:{v} -->',
            'First paragraph.\n\n<!-- build-cache:{v} -->\n\nSecond paragraph.',
            '<!-- note --> <!-- run-marker:{v} -->',
            '<!-- note --><!-- run-marker:{v} -->',
            'see <!-- run-marker:{v} --> now',
            'see<!-- run-marker:{v} -->now',
        ],
        ids=[
            'tabs',
            'several blanks',
            'after a commit link',
            'between paragraphs',
            'after a closed comment',
            'glued to a closed comment',
            'text set apart',
            'text glued',
        ],
    )
    @pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])
    def test_the_value_is_marked_wherever_the_comment_stands(self, template: str, value: str) -> None:
        text = template.format(v=value, c=hex_value(5))

        assert marks_over(text, value) == [(value, 'hex id')]

    @pytest.mark.parametrize('separator', ['\n', ' ', ''], ids=['apart', 'a blank between', 'glued'])
    def test_two_marker_comments_are_both_marked(self, separator: str) -> None:
        text = f'<!-- review-state:{ID32} -->{separator}<!-- build-cache:{ID64} -->'

        assert marked(text) == [(ID32, 'hex id'), (ID64, 'hex id')]

    def test_a_secret_under_a_label_the_rules_take_for_no_secret_name_is_marked(self) -> None:
        assert KeyValues().name_kind('otp-seed') is None
        assert marked(f'<!-- otp-seed:{ID32} -->') == [(ID32, 'hex id')]


class TestALabelThatNamesASecret:
    @pytest.mark.parametrize('label', ['vault-pass', 'pass-phrase', 'credential-id', 'auth-hash'])
    @pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])
    def test_only_the_name_check_keeps_the_value_unmarked(self, label: str, value: str) -> None:
        text = f'<!-- {label}:{value} -->'

        assert KeyValues().name_kind(label) is not None
        assert rules_report_nothing(text)
        assert value_is_unmarked(text, value)

    def test_a_naming_word_given_to_the_stage_counts_like_a_built_in_one(self) -> None:
        words = NamingWords.builtin().merged(NamingWords(kinds={}, identifiers={'password': ['kennwort']}))
        text = f'<!-- db-kennwort:{ID32} -->'

        assert value_is_unmarked(text, ID32, Allowlist(naming_words=words))
        assert marked(text) == [(ID32, 'hex id')]

    @pytest.mark.parametrize('label', ['api-key', 'db-password', 'client-secret', 'auth-token', 'token-hash'])
    def test_a_label_a_rule_reads_marks_nothing(self, label: str) -> None:
        text = f'<!-- {label}:{ID32} -->'

        assert KeyValues().name_kind(label) is not None
        assert value_is_unmarked(text, ID32)


class TestExclusions:
    def test_the_value_keywords_reads_after_a_naming_word_is_unmarked(self) -> None:
        text = f'<!-- key-id:{ID32} -->'
        start = text.index(ID32)

        assert KeyValues().name_kind('key-id') is None
        assert [(span.start, span.end) for span in Keywords().detect(text)] == [(start, start + len(ID32))]
        assert value_is_unmarked(text, ID32)

    def test_a_token_shape_given_to_the_stage_that_matches_the_value_cuts_the_mark(self) -> None:
        shape = TokenShape(id='acme-hex', pattern=r'[0-9a-f]{32}', kind='api key', prefixes=())
        text = f'<!-- review-state:{ID32} -->'

        assert value_is_unmarked(text, ID32, Allowlist(token_shapes=[shape]))
        assert marked(text) == [(ID32, 'hex id')]


class TestThePatternBounds:
    @pytest.mark.parametrize('length', [31, 33, 40, 63, 65])
    def test_a_value_of_another_length_is_unmarked(self, length: int) -> None:
        value = hex_value(length, length)

        assert value_is_unmarked(f'<!-- review-state:{value} -->', value)

    @pytest.mark.parametrize(
        'template',
        [
            '<!-- review-state:{v} -->'.replace('{v}', ID32[:-1] + 'g'),
            '<!-- review-state:{u} -->',
            '<!-- marker:{v} -->',
            '<!-- review-state-x:{v} -->',
            '<!-- Review-state:{v} -->',
            '<!-- REVIEW-STATE:{v} -->',
            '<!-- review_state:{v} -->',
            '<!-- review-state2:{v} -->',
            '<!-- review-state:{v} done -->',
            '<!-- see review-state:{v} -->',
            '<!-- review-state:{v} build-cache:{o} -->',
            '<!--\nreview-state:{v} -->',
            '<!-- review-state:{v}\n-->',
            '<!-- review-state:{v}-->',
            '<!-- review-state: {v} -->',
            '<!-- review-state:\t{v} -->',
            '<!-- review-state={v} -->',
            '<!--review-state:{v} -->',
            'the marker review-state:{v} is set',
            'the marker `review-state:{v}` is set',
        ],
        ids=[
            'non-hex digit',
            'uuid',
            'one-word label',
            'three-word label',
            'capitalized label',
            'uppercase label',
            'underscore label',
            'digit label',
            'second token',
            'word before the label',
            'two markers',
            'line break after the opener',
            'line break before the closer',
            'closer glued',
            'blank after the colon',
            'tab after the colon',
            'equals',
            'opener glued',
            'in a sentence',
            'in backticks',
        ],
    )
    def test_a_value_outside_the_marker_form_is_unmarked(self, template: str) -> None:
        text = template.format(v=ID32, o=OTHER32, u=UUID)
        value = next(piece for piece in (ID32, ID32[:-1] + 'g', UUID) if piece in text)

        assert value_is_unmarked(text, value)


class TestHowACommentIsRead:
    @pytest.mark.parametrize(
        'template',
        [
            '<!-- note <!-- run-marker:{v} -->',
            '<!-- draft\n\nText.\n<!-- run-marker:{v} -->',
            '<!--> <!-- run-marker:{v} -->',
        ],
        ids=['nested opener', 'opener left open above', 'opener closing nothing'],
    )
    def test_a_marker_inside_a_longer_comment_is_unmarked(self, template: str) -> None:
        text = template.format(v=ID32)

        assert value_is_unmarked(text, ID32)


def vetoed(text: str, start: int, end: int) -> tuple[str, list[str]]:
    model = FakeStage('model', spans=[Span(start, end, Kind.SECRET)])
    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)
    return redaction.text, [text[finding.start : finding.end] for finding in redaction.findings]


class TestTheVeto:
    @pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])
    @pytest.mark.parametrize('from_colon', [False, True], ids=['the value', 'the colon and the value'])
    def test_a_model_finding_on_the_value_is_cut(self, value: str, from_colon: bool) -> None:
        text = f'<!-- review-state:{value} -->'
        start = text.index(value) - from_colon

        assert vetoed(text, start, start + len(value) + from_colon) == (text, [])

    @pytest.mark.parametrize('label', ['vault-pass', 'db-password'])
    def test_a_model_finding_under_a_label_that_names_a_secret_stands(self, label: str) -> None:
        text = f'<!-- {label}:{ID32} -->'
        start = text.index(ID32)

        redacted, findings = vetoed(text, start, start + len(ID32))

        assert findings == [ID32]
        assert ID32 not in redacted
