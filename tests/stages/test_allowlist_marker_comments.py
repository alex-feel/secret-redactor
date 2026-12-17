"""Tests of the marker the allowlist marks in a marker comment, `<!-- label:id -->`: its label, colon and id."""

import random
import string

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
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
KIND = 'comment marker'
IDS = pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])

SECRET_LABELS = ['vault-pass', 'pass-phrase', 'credential-id', 'auth-hash']
RULE_READ_LABELS = ['api-key', 'db-password', 'client-secret', 'auth-token', 'token-hash']
LENGTHS = [31, 33, 40, 63, 65]
OUTSIDE_THE_FORM = [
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
]
OUTSIDE_THE_FORM_IDS = [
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
]
INSIDE_A_LONGER_COMMENT = [
    '<!-- note <!-- run-marker:{v} -->',
    '<!-- draft\n\nText.\n<!-- run-marker:{v} -->',
    '<!--> <!-- run-marker:{v} -->',
]
INSIDE_A_LONGER_COMMENT_IDS = ['nested opener', 'opener left open above', 'opener closing nothing']
LABEL_LITERALS = (
    'review-state',
    'marker',
    'review-state-x',
    'Review-state',
    'REVIEW-STATE',
    'review_state',
    'review-state2',
    'run-marker',
    'build-cache',
)
"""The labels the templates above write, as written there."""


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


def label_and_colon(text: str, label: str) -> range:
    """Return the offsets of the first occurrence of a label written before a colon, the colon included."""
    start = text.index(f'{label}:')
    return range(start, start + len(label) + 1)


class TestTheMarkerIsMarked:
    @pytest.mark.parametrize(
        'value',
        [ID32, ID64, ID32.upper(), ID64.upper(), ''.join(c.upper() if i % 2 else c for i, c in enumerate(ID32))],
        ids=['32 digits', '64 digits', 'uppercase 32', 'uppercase 64', 'mixed case'],
    )
    def test_the_label_the_colon_and_the_value_are_marked_as_one_region(self, value: str) -> None:
        assert marked(f'<!-- review-state:{value} -->') == [(f'review-state:{value}', KIND)]

    @pytest.mark.parametrize(
        ('template', 'label'),
        [
            ('<!--\treview-state:{v}\t-->', 'review-state'),
            ('<!--   review-state:{v} \t -->', 'review-state'),
            ('Built from: [{c}](https://git.example.com/team/app/commit/{c})\n\n<!-- review-state:{v} -->', 'review-state'),
            ('First paragraph.\n\n<!-- build-cache:{v} -->\n\nSecond paragraph.', 'build-cache'),
            ('<!-- note --> <!-- run-marker:{v} -->', 'run-marker'),
            ('<!-- note --><!-- run-marker:{v} -->', 'run-marker'),
            ('see <!-- run-marker:{v} --> now', 'run-marker'),
            ('see<!-- run-marker:{v} -->now', 'run-marker'),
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
    @IDS
    def test_the_marker_is_marked_wherever_the_comment_stands(self, template: str, label: str, value: str) -> None:
        text = template.format(v=value, c=hex_value(5))

        assert marks_over(text, value) == [(f'{label}:{value}', KIND)]

    @pytest.mark.parametrize('separator', ['\n', ' ', ''], ids=['apart', 'a blank between', 'glued'])
    def test_two_marker_comments_are_both_marked(self, separator: str) -> None:
        text = f'<!-- review-state:{ID32} -->{separator}<!-- build-cache:{ID64} -->'

        assert marked(text) == [(f'review-state:{ID32}', KIND), (f'build-cache:{ID64}', KIND)]

    def test_a_secret_under_a_label_the_rules_take_for_no_secret_name_is_marked(self) -> None:
        assert KeyValues().name_kind('otp-seed') is None
        assert marked(f'<!-- otp-seed:{ID32} -->') == [(f'otp-seed:{ID32}', KIND)]


class TestALabelThatNamesASecret:
    @pytest.mark.parametrize('label', SECRET_LABELS)
    @IDS
    def test_only_the_name_check_keeps_the_value_unmarked(self, label: str, value: str) -> None:
        text = f'<!-- {label}:{value} -->'

        assert KeyValues().name_kind(label) is not None
        assert rules_report_nothing(text)
        assert value_is_unmarked(text, value)

    def test_a_naming_word_given_to_the_stage_counts_like_a_built_in_one(self) -> None:
        words = NamingWords.builtin().merged(NamingWords(kinds={}, identifiers={'password': ['kennwort']}))
        text = f'<!-- db-kennwort:{ID32} -->'

        assert value_is_unmarked(text, ID32, Allowlist(naming_words=words))
        assert marked(text) == [(f'db-kennwort:{ID32}', KIND)]

    @pytest.mark.parametrize('label', RULE_READ_LABELS)
    def test_a_label_a_rule_reads_marks_nothing(self, label: str) -> None:
        text = f'<!-- {label}:{ID32} -->'

        assert KeyValues().name_kind(label) is not None
        assert value_is_unmarked(text, ID32)

    @pytest.mark.parametrize('label', SECRET_LABELS + RULE_READ_LABELS)
    @IDS
    def test_the_label_and_the_colon_stay_unmarked_too(self, label: str, value: str) -> None:
        text = f'<!-- {label}:{value} -->'
        control = f'<!-- review-state:{value} -->'

        assert marked_characters(text).isdisjoint(label_and_colon(text, label))
        assert set(label_and_colon(control, 'review-state')) <= marked_characters(control)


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
        assert marked(text) == [(f'review-state:{ID32}', KIND)]

    def test_the_label_and_the_colon_stay_marked_when_keywords_reads_the_value(self) -> None:
        text = f'<!-- key-id:{ID32} -->'
        start = text.index(ID32)

        assert [(span.start, span.end) for span in Keywords().detect(text)] == [(start, start + len(ID32))]
        assert marked(text) == [('key-id:', KIND)]

    def test_the_label_and_the_colon_stay_marked_when_a_naming_word_before_the_comment_reads_the_value(self) -> None:
        comment = f'<!-- queue-pointer:{ID32} -->'
        text = f'passwd {comment}'
        findings = Redactor(default_rules()).redact_with_findings(text).findings

        assert [text[finding.start : finding.end] for finding in findings] == [ID32]
        assert marked(comment) == [(f'queue-pointer:{ID32}', KIND)]
        assert marked(text) == [('queue-pointer:', KIND)]

    def test_a_token_shape_that_matches_the_value_leaves_the_label_and_the_colon(self) -> None:
        shape = TokenShape(id='acme-hex', pattern=r'[0-9a-f]{32}', kind='api key', prefixes=())
        text = f'<!-- review-state:{ID32} -->'

        assert marked(text) == [(f'review-state:{ID32}', KIND)]
        assert marked(text, Allowlist(token_shapes=[shape])) == [('review-state:', KIND)]

    def test_a_token_shape_that_matches_the_label_leaves_the_colon_and_the_value(self) -> None:
        shape = TokenShape(id='acme-label', pattern='review-state', kind='api key', prefixes=())
        text = f'<!-- review-state:{ID32} -->'

        assert marked(text) == [(f'review-state:{ID32}', KIND)]
        assert marked(text, Allowlist(token_shapes=[shape])) == [(f':{ID32}', KIND)]

    def test_a_naming_word_given_to_the_stage_marks_nothing_of_the_marker(self) -> None:
        words = NamingWords.builtin().merged(NamingWords(kinds={}, identifiers={'password': ['kennwort']}))
        text = f'<!-- db-kennwort:{ID32} -->'

        assert marked(text) == [(f'db-kennwort:{ID32}', KIND)]
        assert marked(text, Allowlist(naming_words=words)) == []


def assert_no_marker_and_no_label_is_marked(text: str) -> None:
    characters = marked_characters(text)
    assert all(span.kind != KIND for span in Allowlist().detect(text))
    for label in LABEL_LITERALS:
        start = text.find(label)
        while start != -1:
            assert characters.isdisjoint(range(start, start + len(label))), label
            start = text.find(label, start + 1)


class TestThePatternBounds:
    @pytest.mark.parametrize('length', LENGTHS)
    def test_a_value_of_another_length_is_unmarked(self, length: int) -> None:
        value = hex_value(length, length)

        assert value_is_unmarked(f'<!-- review-state:{value} -->', value)

    @pytest.mark.parametrize('template', OUTSIDE_THE_FORM, ids=OUTSIDE_THE_FORM_IDS)
    def test_a_value_outside_the_marker_form_is_unmarked(self, template: str) -> None:
        text = template.format(v=ID32, o=OTHER32, u=UUID)
        value = next(piece for piece in (ID32, ID32[:-1] + 'g', UUID) if piece in text)

        assert value_is_unmarked(text, value)

    @pytest.mark.parametrize('length', LENGTHS)
    def test_the_label_of_a_value_of_another_length_is_unmarked(self, length: int) -> None:
        assert_no_marker_and_no_label_is_marked(f'<!-- review-state:{hex_value(length, length)} -->')

    @pytest.mark.parametrize('template', OUTSIDE_THE_FORM, ids=OUTSIDE_THE_FORM_IDS)
    def test_the_label_outside_the_marker_form_is_unmarked(self, template: str) -> None:
        assert_no_marker_and_no_label_is_marked(template.format(v=ID32, o=OTHER32, u=UUID))


class TestHowACommentIsRead:
    @pytest.mark.parametrize('template', INSIDE_A_LONGER_COMMENT, ids=INSIDE_A_LONGER_COMMENT_IDS)
    def test_a_marker_inside_a_longer_comment_is_unmarked(self, template: str) -> None:
        text = template.format(v=ID32)

        assert value_is_unmarked(text, ID32)

    @pytest.mark.parametrize('template', INSIDE_A_LONGER_COMMENT, ids=INSIDE_A_LONGER_COMMENT_IDS)
    def test_the_label_of_a_marker_inside_a_longer_comment_is_unmarked(self, template: str) -> None:
        assert_no_marker_and_no_label_is_marked(template.format(v=ID32))


def vetoed(text: str, start: int, end: int) -> tuple[str, list[str]]:
    model = FakeStage('model', spans=[Span(start, end, Kind.SECRET)])
    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)
    return redaction.text, [text[finding.start : finding.end] for finding in redaction.findings]


def vetoed_all(text: str, ranges: list[tuple[int, int]], stage: Allowlist | None = None) -> tuple[str, list[str]]:
    """Return the text and the findings left when a model's findings over the ranges go through a veto."""
    model = FakeStage('model', spans=[Span(start, end, Kind.SECRET) for start, end in ranges])
    redaction = Redactor([veto(widen(model), by=stage or Allowlist())]).redact_with_findings(text)
    return redaction.text, [text[finding.start : finding.end] for finding in redaction.findings]


class TestTheVeto:
    @IDS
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

    @pytest.mark.parametrize(
        'row',
        [
            'label',
            'value',
            'label and colon',
            'colon and value',
            'label, colon and value',
            'colon',
            'whole comment',
            'label and 8 digits',
            'label beside value',
        ],
    )
    @IDS
    def test_a_model_finding_inside_the_comment_is_cut_whole(self, row: str, value: str) -> None:
        text = f'see <!-- review-state:{value} -->'
        label = text.index('review-state')
        colon = label + len('review-state')
        end = colon + 1 + len(value)
        ranges = {
            'label': [(label, colon)],
            'value': [(colon + 1, end)],
            'label and colon': [(label, colon + 1)],
            'colon and value': [(colon, end)],
            'label, colon and value': [(label, end)],
            'colon': [(colon, colon + 1)],
            'whole comment': [(text.index('<!--'), len(text))],
            'label and 8 digits': [(label, colon + 9)],
            'label beside value': [(label, colon), (colon + 1, end)],
        }[row]

        assert vetoed_all(text, ranges) == (text, [])

    @IDS
    def test_a_model_finding_running_in_from_the_text_before_keeps_that_text(self, value: str) -> None:
        text = f'see <!-- review-state:{value} -->'

        assert vetoed_all(text, [(0, text.index(' -->'))]) == (
            f'[redacted secret 1]review-state:{value} -->',
            ['see <!-- '],
        )

    @IDS
    def test_a_model_finding_on_a_label_that_names_a_secret_stands(self, value: str) -> None:
        text = f'see <!-- vault-pass:{value} -->'
        label = text.index('vault-pass')

        assert vetoed_all(text, [(label, label + len('vault-pass'))]) == (
            f'see <!-- [redacted secret 1]:{value} -->',
            ['vault-pass'],
        )


class TestTheStatedCost:
    def test_a_secret_written_as_the_label_is_marked_so_a_model_finding_on_it_is_cut(self) -> None:
        rng = random.Random(7)
        label = '-'.join(''.join(rng.choice(string.ascii_lowercase) for _ in range(8)) for _ in range(2))
        text = f'see <!-- {label}:{ID32} -->'
        start = text.index(label)
        finding = [(start, start + len(label))]
        shape = TokenShape(id='acme-label', pattern=label, kind='api key', prefixes=())

        assert KeyValues().name_kind(label) is None
        assert vetoed_all(text, finding) == (text, [])
        assert vetoed_all(text, finding, Allowlist(token_shapes=[shape])) == (
            f'see <!-- [redacted secret 1]:{ID32} -->',
            [label],
        )


HEADS = ('see ', 'passwd ', 'Password: ', 'The token is ', 'API_KEY=', 'Authorization: Bearer ', 'key ')
PLAIN_LABELS = ('review-state', 'build-cache', 'run-marker', 'queue-pointer')
RULE_LABELS = ('key-id', 'token-id')


def marker_after_a_head(seed: int) -> tuple[str, str, str, int]:
    """Make a text of a drawn head and a marker comment with a drawn label and id.

    Returns:
        The text, the head, the label and the offset where the label starts.
    """
    rng = random.Random(seed)
    head = rng.choice(HEADS)
    pick = rng.randrange(3)
    if pick == 0:
        label = rng.choice(PLAIN_LABELS)
    elif pick == 1:
        label = rng.choice(RULE_LABELS)
    else:
        label = '-'.join(''.join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(2, 12))) for _ in range(2))
    value = synth.make_hex(rng, rng.choice([32, 64]))
    if rng.randrange(2):
        value = value.upper()
    return f'{head}<!-- {label}:{value} -->', head, label, len(head) + len('<!-- ')


RULES = default_rules()


@settings(max_examples=300, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_around_a_marker_comment(seed: int) -> None:
    text, head, label, start = marker_after_a_head(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked_here = marked_characters(text)

    assert marked_here.isdisjoint(reported), text
    if head == 'see ' and label in PLAIN_LABELS:
        assert set(range(start, len(text) - len(' -->'))) <= marked_here, text
