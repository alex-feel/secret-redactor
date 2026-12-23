"""Tests of a bare hex id assigned to a plain name, which the allowlist marks when the text shows it elsewhere."""

import random
from collections.abc import Sequence

import pytest
from hypothesis import example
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
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

ID32 = hex_value(51, 32)
ID40 = hex_value(52, 40)
ID64 = hex_value(53, 64)
OTHER32 = hex_value(54, 32)
UUID = '-'.join((OTHER32[:8], OTHER32[8:12], OTHER32[12:16], OTHER32[16:20], OTHER32[20:]))
VALUES = pytest.mark.parametrize(
    'value',
    [ID32, ID40, ID64, ID32.upper(), ID40.upper(), ID64.upper()],
    ids=['32', '40', '64', 'uppercase 32', 'uppercase 40', 'uppercase 64'],
)


def challenge_url(value: str) -> str:
    return f'https://app.example.com/.well-known/site-challenge/{value}'


def assigned_at(text: str, head: str, value: str) -> int:
    """Return where the value written right after a head, such as `site-challenge=`, starts in a text."""
    return text.index(head + value) + len(head)


def marks_at(text: str, start: int, length: int, stage: Allowlist | None = None) -> list[tuple[str, str]]:
    """Return what the allowlist marks over the characters from a start, as text and kind."""
    end = start + length
    return [
        (text[span.start : span.end], span.kind)
        for span in (stage or Allowlist()).detect(text)
        if span.start < end and start < span.end
    ]


def unmarked_at(text: str, start: int, length: int, stage: Allowlist | None = None) -> bool:
    return marked_characters(text, stage or Allowlist()).isdisjoint(range(start, start + length))


def all_marked_at(text: str, start: int, length: int, stage: Allowlist | None = None) -> bool:
    return set(range(start, start + length)) <= marked_characters(text, stage or Allowlist())


class TestTheAssignedIdIsMarked:
    @VALUES
    def test_a_url_above_the_assignment_shows_the_id(self, value: str) -> None:
        url = challenge_url(value)
        text = f'Serve a file at\n{url}\nwith the body\nsite-challenge={value}\n'

        assert marked(text) == [(url, 'url part'), (value, 'hex id')]

    @VALUES
    def test_a_url_below_the_assignment_shows_the_id(self, value: str) -> None:
        url = challenge_url(value)
        text = f'site-challenge={value}\nis served at {url}'

        assert marked(text) == [(value, 'hex id'), (url, 'url part')]

    @pytest.mark.parametrize('value', [ID32, ID40, ID64], ids=['32', '40', '64'])
    def test_the_id_standing_alone_in_a_sentence_shows_it(self, value: str) -> None:
        text = f'The fix landed in {value} today.\ncommit={value}'

        assert marked(text) == [(value, 'hex id'), (value, 'hex id')]
        assert text.index(value) != assigned_at(text, 'commit=', value)

    @pytest.mark.parametrize(
        ('line', 'head'),
        [
            ('site-challenge={v}', 'site-challenge='),
            ('site-challenge = {v}', 'site-challenge = '),
            ('site-challenge: {v}', 'site-challenge: '),
            ('site-challenge := {v}', 'site-challenge := '),
            ('"site-challenge": "{v}"', '"site-challenge": "'),
            ('site-challenge="{v}"', 'site-challenge="'),
            ("site-challenge='{v}'", "site-challenge='"),
            ('run --site-challenge={v} now', '--site-challenge='),
            ('<meta name="site-challenge" content="{v}">', 'content="'),
        ],
        ids=[
            'glued equals',
            'spaced equals',
            'colon',
            'walrus',
            'json',
            'double quotes',
            'single quotes',
            'option',
            'html attribute',
        ],
    )
    @pytest.mark.parametrize('value', [ID40, ID64], ids=['40', '64'])
    def test_every_assignment_form_is_marked(self, line: str, head: str, value: str) -> None:
        text = f'{challenge_url(value)}\n{line.format(v=value)}'

        assert marks_at(text, assigned_at(text, head, value), len(value)) == [(value, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        [
            'site-challenge={v}.',
            'site-challenge={v}, then reload',
            '(set site-challenge={v}).',
            'site-challenge={v}. Then reload',
        ],
        ids=['period at the end', 'comma', 'closer and period', 'period mid-line'],
    )
    def test_the_punctuation_a_sentence_puts_after_the_id_stays_unmarked(self, line: str) -> None:
        text = f'{challenge_url(ID64)}\n{line.format(v=ID64)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', ID64), len(ID64) + 1) == [(ID64, 'hex id')]

    @pytest.mark.parametrize(
        ('copy', 'value'),
        [
            ('https://example.com/check?ref={v}&page=2', ID40),
            ('https://{v}.example.com/status', ID32),
            ('https://example.com/build#{v}', ID40),
            ('https://example.com/files/{v}.txt', ID40),
            ('https://example.com/files/v2-{v}', ID40),
            ('https://example.com/files/build_{v}', ID40),
            ('docs=https://example.com/files/{v}', ID40),
            ('[{v}](docs/build.md)', ID40),
            ('<!-- review-state:{v} -->', ID32),
            ('<!-- review-state:{v} -->', ID64),
        ],
        ids=[
            'plain-named query value',
            'host label',
            'fragment',
            'file name',
            'after a dash',
            'after an underscore',
            'url under a plain name',
            'link label',
            'marker comment 32',
            'marker comment 64',
        ],
    )
    def test_each_kind_of_copy_shows_the_id(self, copy: str, value: str) -> None:
        line = copy.format(v=value)
        text = f'{line}\nbuild-ref={value}'
        assigned = assigned_at(text, 'build-ref=', value)

        assert all_marked_at(text, text.index(value), len(value))
        assert marks_at(text, assigned, len(value)) == [(value, 'hex id')]

    @pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])
    def test_the_id_of_a_marker_comment_shows_it(self, value: str) -> None:
        text = f'<!-- review-state:{value} -->\nbuild-ref={value}'

        assert marked(text) == [(f'review-state:{value}', 'comment marker'), (value, 'hex id')]

    @pytest.mark.parametrize('form', ['{w}-state', 'review-{w}'], ids=['first word', 'second word'])
    def test_the_label_of_a_marker_comment_shows_no_id(self, form: str) -> None:
        rng = random.Random(11)
        word = ''.join(rng.choice('abcdef') for _ in range(32))
        label = form.format(w=word)
        text = f'<!-- {label}:{ID32} -->\nbuild-ref={word}'
        control = f'https://example.com/files/{word}\nbuild-ref={word}'

        assert KeyValues().name_kind(label) is None
        assert unmarked_at(text, assigned_at(text, 'build-ref=', word), len(word))
        assert marked(text) == [(f'{label}:{ID32}', 'comment marker')]
        assert marks_at(control, assigned_at(control, 'build-ref=', word), len(word)) == [(word, 'hex id')]

    def test_the_id_of_a_marker_comment_a_rule_reports_shows_nothing(self) -> None:
        comment = f'<!-- key-id:{ID32} -->'
        text = f'{comment}\nbuild-ref={ID32}'

        assert unmarked_at(text, assigned_at(text, 'build-ref=', ID32), len(ID32))
        assert marks_at(text, 0, len(comment)) == [('key-id:', 'comment marker')]

    def test_a_token_shape_over_the_label_of_a_marker_comment_leaves_the_id_showing(self) -> None:
        shape = TokenShape(id='acme-label', pattern='review-state', kind='api key', prefixes=())
        text = f'<!-- review-state:{ID32} -->\nbuild-ref={ID32}'

        assert marked(text, Allowlist(token_shapes=[shape])) == [(f':{ID32}', 'comment marker'), (ID32, 'hex id')]

    @pytest.mark.parametrize(
        ('line', 'head'),
        [
            ('Body: site-challenge={v}', 'site-challenge='),
            ('Cookie: sid={v}', 'sid='),
            ('x=y={v}', 'y='),
            ('ARGS="--site-challenge={v}"', '--site-challenge='),
        ],
        ids=['header value', 'cookie', 'chained equals', 'quoted option'],
    )
    def test_an_assignment_inside_the_value_of_another_is_marked(self, line: str, head: str) -> None:
        text = f'{challenge_url(ID40)}\n{line.format(v=ID40)}'

        assert all_marked_at(text, text.index(ID40), len(ID40))
        assert marks_at(text, assigned_at(text, head, ID40), len(ID40)) == [(ID40, 'hex id')]

    def test_an_id_assigned_twice_and_shown_once_is_marked_twice(self) -> None:
        text = f'site-challenge={ID40}\n{challenge_url(ID40)}\nbuild-ref: {ID40}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', ID40), len(ID40)) == [(ID40, 'hex id')]
        assert marks_at(text, assigned_at(text, 'build-ref: ', ID40), len(ID40)) == [(ID40, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        ['<!-- note --> site-challenge={v}', 'site-challenge={v} <!-- note -->', '<!-- draft\nsite-challenge={v}'],
        ids=['after a closed comment', 'before a comment', 'after an opener left open'],
    )
    def test_an_assignment_outside_every_html_comment_is_marked(self, line: str) -> None:
        text = f'{challenge_url(ID40)}\n{line.format(v=ID40)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', ID40), len(ID40)) == [(ID40, 'hex id')]

    def test_a_copy_behind_a_password_placeholder_shows_the_id_on_a_second_pass(self) -> None:
        text = f'https://deploy:[redacted password 1]@example.com/check?ref={ID40}\nbuild-ref={ID40}'

        assert all_marked_at(text, text.index(ID40), len(ID40))
        assert marks_at(text, assigned_at(text, 'build-ref=', ID40), len(ID40)) == [(ID40, 'hex id')]


class TestTheCopyDoesNotShowTheId:
    @pytest.mark.parametrize(
        'template',
        [
            'site-challenge={v}',
            'site-challenge: {v}\nbuild-ref={v}',
            '{u}\nsite-challenge={v}',
            'https://example.com/files/x{v}\nsite-challenge={v}',
            'https://example.com/files/{v}0\nsite-challenge={v}',
            'https://example.com/files/é{v}\nsite-challenge={v}',
            'https://example.com/check?token={v}\nsite-challenge={v}',
            'site-challenge={v}\nhttps://example.com/check?token={v}',
            '[notes](files/{v})\nsite-challenge={v}',
        ],
        ids=[
            'no copy',
            'assigned twice',
            'another case',
            'letter before',
            'digit after',
            'letter of another alphabet before',
            'credential-named query value',
            'credential-named query value below',
            'relative link target',
        ],
    )
    def test_the_assigned_id_stays_unmarked(self, template: str) -> None:
        text = template.format(v=ID64, u=challenge_url(ID64.upper()))
        heads = [head for head in ('site-challenge=', 'site-challenge: ', 'build-ref=') if head + ID64 in text]

        assert heads
        for head in heads:
            assert unmarked_at(text, assigned_at(text, head, ID64), len(ID64)), head

    def test_a_digest_holding_the_id_does_not_show_it(self) -> None:
        text = f'pull app@sha256:{ID64}\nsite-challenge={ID64}'

        assert marks_at(text, text.index(ID64), len(ID64)) == [(f'app@sha256:{ID64}', 'digest')]
        assert unmarked_at(text, assigned_at(text, 'site-challenge=', ID64), len(ID64))

    def test_a_copy_whose_mark_ends_before_a_letter_touching_it_does_not_show_it(self) -> None:
        shape = TokenShape(id='acme-suffix', pattern=r'xq[0-9]{6}', kind='api key')
        stage = Allowlist(token_shapes=[shape])
        text = f'https://example.com/files/{ID40}xq123456\nsite-challenge={ID40}'

        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert unmarked_at(text, assigned_at(text, 'site-challenge=', ID40), len(ID40), stage)

    def test_a_copy_whose_mark_starts_after_a_digit_touching_it_does_not_show_it(self) -> None:
        shape = TokenShape(id='acme-prefix', pattern=r'xq[0-9]{6}', kind='api key')
        stage = Allowlist(token_shapes=[shape])
        text = f'https://example.com/files/xq123456{ID40}\nsite-challenge={ID40}'

        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert unmarked_at(text, assigned_at(text, 'site-challenge=', ID40), len(ID40), stage)

    def test_only_the_assigned_id_the_text_shows_is_marked(self) -> None:
        other = hex_value(55, 40)
        text = f'{challenge_url(ID40)}\nsite-challenge={ID40}\nother-ref: {other}'

        assert all_marked_at(text, text.index(ID40), len(ID40))
        assert marks_at(text, assigned_at(text, 'site-challenge=', ID40), len(ID40)) == [(ID40, 'hex id')]
        assert unmarked_at(text, assigned_at(text, 'other-ref: ', other), len(other))


class TestNothingElseChanges:
    def test_a_query_value_behind_a_password_placeholder_keeps_the_marks_of_the_raw_url(self) -> None:
        text = f'https://deploy:[redacted password 1]@example.com/check?ref={ID40}'

        assert marked(text) == [
            ('https://deploy:', 'url part'),
            ('[redacted password 1]', 'placeholder'),
            (f'@example.com/check?ref={ID40}', 'url part'),
        ]


class TestTheAssignmentKeepsTheIdUnmarked:
    @pytest.mark.parametrize('name', ['api-key', 'db-password', 'session-token'])
    def test_a_name_that_names_a_secret(self, name: str) -> None:
        url = challenge_url(ID40)
        text = f'{url}\n{name}={ID40}'

        assert KeyValues().name_kind(name) is not None
        assert all_marked_at(text, text.index(ID40), len(ID40))
        assert unmarked_at(text, assigned_at(text, f'{name}=', ID40), len(ID40))

    @pytest.mark.parametrize('name', ['DB_PASS', 'PGPASSWORD', 'x-auth', 'client-credential', 'pass-code', 'sshpass'])
    def test_a_name_only_key_values_takes_for_a_secret_name(self, name: str) -> None:
        text = f'{challenge_url(ID40)}\n{name}={ID40}'

        assert KeyValues().name_kind(name) is not None
        assert all_marked_at(text, text.index(ID40), len(ID40))
        assert unmarked_at(text, assigned_at(text, f'{name}=', ID40), len(ID40))

    def test_a_naming_word_given_to_the_stage_counts_like_a_built_in_one(self) -> None:
        words = NamingWords.builtin().merged(NamingWords(kinds={}, identifiers={'password': ['kennwort']}))
        stage = Allowlist(naming_words=words)
        text = f'{challenge_url(ID40)}\ndb-kennwort={ID40}'
        assigned = assigned_at(text, 'db-kennwort=', ID40)

        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert unmarked_at(text, assigned, len(ID40), stage)
        assert marks_at(text, assigned, len(ID40)) == [(ID40, 'hex id')]

    def test_the_value_keywords_reads_after_a_naming_word(self) -> None:
        text = f'{challenge_url(ID40)}\nkey={ID40}'
        assigned = assigned_at(text, 'key=', ID40)

        assert KeyValues().name_kind('key') is None
        assert (assigned, assigned + len(ID40)) in [(span.start, span.end) for span in Keywords().detect(text)]
        assert all_marked_at(text, text.index(ID40), len(ID40))
        assert unmarked_at(text, assigned, len(ID40))

    def test_a_token_shape_given_to_the_stage_that_matches_the_id(self) -> None:
        shape = TokenShape(id='acme-challenge', pattern=r'site-challenge=([0-9a-f]{40})', kind='api key', group=1)
        stage = Allowlist(token_shapes=[shape])
        text = f'{challenge_url(ID40)}\nsite-challenge={ID40}'
        assigned = assigned_at(text, 'site-challenge=', ID40)

        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert unmarked_at(text, assigned, len(ID40), stage)
        assert marks_at(text, assigned, len(ID40)) == [(ID40, 'hex id')]

    @pytest.mark.parametrize('length', [31, 33, 39, 41, 63, 65])
    def test_a_value_of_another_length(self, length: int) -> None:
        value = hex_value(length, length)
        text = f'{challenge_url(value)}\nsite-challenge={value}'

        assert all_marked_at(text, text.index(value), len(value))
        assert unmarked_at(text, assigned_at(text, 'site-challenge=', value), len(value))

    @pytest.mark.parametrize(
        ('line', 'head', 'written'),
        [
            ('site-challenge=0x{v}', 'site-challenge=', '0x{v}'),
            ('site-challenge={v}g', 'site-challenge=', '{v}g'),
            ('site-challenge="{v}."', 'site-challenge="', '{v}.'),
        ],
        ids=['0x prefix', 'letter suffix', 'period inside quotes'],
    )
    def test_a_value_with_more_than_the_id(self, line: str, head: str, written: str) -> None:
        text = f'{challenge_url(ID40)}\n{line.format(v=ID40)}'
        value = written.format(v=ID40)

        assert all_marked_at(text, text.index(ID40), len(ID40))
        assert unmarked_at(text, assigned_at(text, head, value), len(value))

    def test_an_assigned_uuid_shown_in_a_url(self) -> None:
        text = f'{challenge_url(UUID)}\nsite-challenge={UUID}'

        assert all_marked_at(text, text.index(UUID), len(UUID))
        assert unmarked_at(text, assigned_at(text, 'site-challenge=', UUID), len(UUID))

    @pytest.mark.parametrize(
        ('comment', 'head'),
        [
            ('<!-- review-state: {v} -->', 'review-state: '),
            ('<!-- review-state:\t{v} -->', 'review-state:\t'),
            ('<!-- review-state={v} -->', 'review-state='),
            ('<!-- "review-state": "{v}" -->', '"review-state": "'),
            ('<!--\nBuild notes.\nreview-state={v}\nThe cache was warm.\n-->', 'review-state='),
            ('<!--> review-state={v} -->', 'review-state='),
        ],
        ids=['blank after the colon', 'tab after the colon', 'equals', 'json', 'several lines', 'opener closing nothing'],
    )
    @pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])
    def test_an_assignment_inside_an_html_comment(self, comment: str, head: str, value: str) -> None:
        text = f'{challenge_url(value)}\n\n{comment.format(v=value)}'

        assert all_marked_at(text, text.index(value), len(value))
        assert unmarked_at(text, assigned_at(text, head, value), len(value))


PLAIN_NAMES = ('site-challenge', 'build-ref', 'commit', 'release_id')
RULE_NAMES = ('key', 'key-id', 'token-id', 'pass-code')
FORMS = ('{n}={v}', '{n} = {v}', '{n}: {v}', '{n} := {v}', '"{n}": "{v}"', '--{n}={v}', '{n}="{v}"', '{n}={v}.')
COPIES = (
    'see https://example.com/files/{v}',
    'https://example.org/check?ref={v}&page=2',
    'https://example.net/a/{v}.txt',
    'landed in {v}.',
    '(see {v}). next',
)


PLAIN_LABELS = ('Body: {a}', 'Response body: {a}', '- Body: {a}', '  body: {a}')
CLOSING_LABELS = ('Body: `{a}`', '{"status": 200, "body": "{a}"}')
SECRET_LABELS = ('DB_PASS: {a}', '{"DB_PASS": "{a}"}')


def drawn_lines(seed: int, labels: Sequence[str] = ('{a}',)) -> tuple[str, str, int, str, str, str]:
    """Make a text that assigns a hex id in a drawn form, written into a drawn line, and shows it on another line.

    Returns:
        The text, the name, the offset of the assigned id, the id, the form and the line.
    """
    rng = random.Random(seed)
    value = synth.make_hex(rng, rng.choice([32, 40, 64]))
    case = rng.randrange(3)
    if case == 1:
        value = value.upper()
    elif case == 2:
        value = ''.join(character.upper() if rng.randrange(2) else character for character in value)
    name = rng.choice((*PLAIN_NAMES, *RULE_NAMES))
    form = rng.choice(FORMS)
    label = rng.choice(labels)
    line = label.replace('{a}', form.format(n=name, v=value))
    copy = rng.choice(COPIES).format(v=value)
    head = label.split('{a}')[0] + form.split('{v}')[0].format(n=name)
    if rng.randrange(2):
        text = f'{line}\n{copy}'
        start = len(head)
    else:
        text = f'{copy}\n{line}'
        start = len(copy) + 1 + len(head)
    return text, name, start, value, form, label


def assigned_lines(seed: int) -> tuple[str, str, int, str]:
    """Make a text that assigns a hex id in a drawn form and shows it on another line.

    Returns:
        The text, the name, the offset of the assigned id and the id.
    """
    text, name, start, value, _, _ = drawn_lines(seed)
    return text, name, start, value


RULES = default_rules()


@settings(max_examples=300, deadline=None)
@given(seed=st.integers(0, 2**32))
@example(seed=84224)
def test_no_rule_reports_what_the_allowlist_marks_in_an_assigned_hex_id(seed: int) -> None:
    text, name, start, value = assigned_lines(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked_here = marked_characters(text)

    assert marked_here.isdisjoint(reported), text
    if name in PLAIN_NAMES:
        assert set(range(start, start + len(value))) - reported <= marked_here, text


@settings(max_examples=300, deadline=None)
@given(seed=st.integers(0, 2**32))
@example(seed=84224)
def test_no_rule_reports_what_the_allowlist_marks_in_an_assigned_hex_id_inside_another_value(seed: int) -> None:
    text, name, start, value, form, label = drawn_lines(seed, (*PLAIN_LABELS, *CLOSING_LABELS, *SECRET_LABELS))
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked_here = marked_characters(text)

    assert marked_here.isdisjoint(reported), text
    if name in PLAIN_NAMES and (label in PLAIN_LABELS or (label in CLOSING_LABELS and form != '{n}={v}.')):
        assert set(range(start, start + len(value))) - reported <= marked_here, text


TOKEN_PREFIX = 'EA' + 'AA'
TOKEN_SHAPED_ID = TOKEN_PREFIX + hex_value(56, 60).upper()


class TestAnIdThatOpensWithATokenPrefix:
    def test_in_capitals_a_rule_reports_it_and_the_allowlist_marks_none_of_it(self) -> None:
        text = f'{challenge_url(TOKEN_SHAPED_ID)}\nsite-challenge={TOKEN_SHAPED_ID}'
        copies = [text.index(TOKEN_SHAPED_ID), assigned_at(text, 'site-challenge=', TOKEN_SHAPED_ID)]
        reported = [(span.start, span.end) for span in TokenShapes().detect(text)]

        assert copies[0] != copies[1]
        for start in copies:
            assert (start, start + len(TOKEN_SHAPED_ID)) in reported
            assert unmarked_at(text, start, len(TOKEN_SHAPED_ID))

    def test_in_lowercase_no_rule_reports_it_and_the_allowlist_marks_it_whole(self) -> None:
        value = TOKEN_SHAPED_ID.lower()
        text = f'{challenge_url(value)}\nsite-challenge={value}'
        assigned = assigned_at(text, 'site-challenge=', value)
        reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}

        for start in (text.index(value), assigned):
            assert reported.isdisjoint(range(start, start + len(value)))
        assert marks_at(text, assigned, len(value)) == [(value, 'hex id')]


def vetoed(text: str, start: int, end: int) -> tuple[str, list[tuple[int, str]]]:
    model = FakeStage('model', spans=[Span(start, end, Kind.SECRET)])
    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)
    return redaction.text, [(finding.start, text[finding.start : finding.end]) for finding in redaction.findings]


class TestTheVeto:
    @pytest.mark.parametrize('value', [ID32, ID40, ID64], ids=['32', '40', '64'])
    def test_a_finding_on_the_assigned_id_is_cut(self, value: str) -> None:
        text = f'{challenge_url(value)}\n\nsite-challenge={value}\n'
        start = assigned_at(text, 'site-challenge=', value)

        assert vetoed(text, start, start + len(value)) == (text, [])

    def test_a_finding_from_the_equals_sign_is_cut_whole(self) -> None:
        text = f'{challenge_url(ID64)}\nsite-challenge={ID64}'
        start = assigned_at(text, 'site-challenge=', ID64)

        assert vetoed(text, start - 1, start + len(ID64)) == (text, [])

    @pytest.mark.parametrize('tail', ['.', '. Then reload the page.'], ids=['end of the text', 'line goes on'])
    def test_a_finding_through_the_sentence_period_is_cut_whole(self, tail: str) -> None:
        text = f'{challenge_url(ID64)}\nsite-challenge={ID64}{tail}'
        start = assigned_at(text, 'site-challenge=', ID64)

        assert vetoed(text, start, start + len(ID64) + 1) == (text, [])

    def test_a_finding_under_a_name_that_names_a_secret_stands(self) -> None:
        text = f'{challenge_url(ID64)}\ndb-password={ID64}'
        start = assigned_at(text, 'db-password=', ID64)

        redacted, findings = vetoed(text, start, start + len(ID64))

        assert (start, ID64) in findings
        assert f'db-password={ID64}' not in redacted

    def test_a_finding_with_no_other_copy_in_the_text_stands(self) -> None:
        text = f'Serve a file with the body\nsite-challenge={ID64}'
        start = assigned_at(text, 'site-challenge=', ID64)

        assert vetoed(text, start, start + len(ID64))[1] == [(start, ID64)]


LABELLED_LINES = pytest.mark.parametrize(
    'line',
    [
        'Body: site-challenge={v}',
        'Response body: site-challenge={v}',
        '- Body: site-challenge={v}',
        'Body: `site-challenge={v}`',
        'Example: `site-challenge={v}`',
        '{{"status": 200, "body": "site-challenge={v}"}}',
        '  body: site-challenge={v}',
    ],
    ids=[
        'label',
        'two-word label',
        'list item',
        'backticks after a label',
        'backticks after example',
        'json field',
        'yaml field',
    ],
)
WITH_A_LINK = '[notes](docs/build.md)'
WITH_A_URL = 'https://example.com/files/a'


class TestAnAssignmentInsideAPlainNamedValue:
    @LABELLED_LINES
    @VALUES
    def test_the_id_is_marked_when_the_text_shows_it(self, line: str, value: str) -> None:
        url = challenge_url(value)
        text = f'{url}\n{line.format(v=value)}'

        assert marked(text) == [(url, 'url part'), (value, 'hex id')]

    @LABELLED_LINES
    @VALUES
    def test_with_no_copy_nothing_is_marked(self, line: str, value: str) -> None:
        assert marked(line.format(v=value)) == []

    @pytest.mark.parametrize('value', [ID32, ID40, ID64], ids=['32', '40', '64'])
    def test_the_id_standing_alone_in_a_sentence_shows_it(self, value: str) -> None:
        text = f'The fix landed in {value} today.\nBody: commit={value}'

        assert marked(text) == [(value, 'hex id'), (value, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        [
            'Body: site-challenge={v}.',
            '(Body: site-challenge={v}).',
            'Body: site-challenge={v}, then reload',
            'Body: site-challenge={v}. Then reload',
        ],
        ids=['period at the end', 'closer and period', 'comma', 'period mid-line'],
    )
    def test_the_punctuation_a_sentence_puts_after_the_id_stays_unmarked(self, line: str) -> None:
        text = f'{challenge_url(ID64)}\n{line.format(v=ID64)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', ID64), len(ID64) + 1) == [(ID64, 'hex id')]

    @pytest.mark.parametrize(
        ('line', 'head', 'control', 'control_head'),
        [
            ('DB_PASS: site-challenge={v}', 'site-challenge=', 'Body: site-challenge={v}', 'site-challenge='),
            (
                '{{"DB_PASS": "site-challenge={v}"}}',
                'site-challenge=',
                '{{"body": "site-challenge={v}"}}',
                'site-challenge=',
            ),
            ('DB_PASS: "note: site-challenge={v}"', 'site-challenge=', 'Body: "note: site-challenge={v}"', 'site-challenge='),
            ('Body: "DB_PASS: site-challenge={v}"', 'site-challenge=', 'Body: "note: site-challenge={v}"', 'site-challenge='),
            ('Body: "note: DB_PASS={v}"', 'DB_PASS=', 'Body: "note: build-ref={v}"', 'build-ref='),
        ],
        ids=['label', 'json field', 'outermost of three', 'middle of three', 'innermost of three'],
    )
    @VALUES
    def test_a_name_that_names_a_secret_keeps_the_id_unmarked(
        self, line: str, head: str, control: str, control_head: str, value: str
    ) -> None:
        url = challenge_url(value)
        text = f'{url}\n{line.format(v=value)}'
        plain = f'{url}\n{control.format(v=value)}'

        assert KeyValues().name_kind('DB_PASS') is not None
        assert unmarked_at(text, assigned_at(text, head, value), len(value))
        assert all_marked_at(text, text.index(value), len(value))
        assert marks_at(plain, assigned_at(plain, control_head, value), len(value)) == [(value, 'hex id')]

    def test_a_naming_word_given_to_the_stage_counts_like_a_built_in_one(self) -> None:
        words = NamingWords.builtin().merged(NamingWords(kinds={}, identifiers={'password': ['kennwort']}))
        stage = Allowlist(naming_words=words)
        text = f'{challenge_url(ID40)}\ndb-kennwort: site-challenge={ID40}'
        assigned = assigned_at(text, 'site-challenge=', ID40)

        assert unmarked_at(text, assigned, len(ID40), stage)
        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert marks_at(text, assigned, len(ID40)) == [(ID40, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        ['DB_PASS: b: site-challenge={v}', '{{"DB_PASS": {{"b": "site-challenge={v}"}}}}'],
        ids=['label', 'json object'],
    )
    @VALUES
    def test_a_name_that_names_a_secret_keeps_only_its_own_value(self, line: str, value: str) -> None:
        text = f'{challenge_url(value)}\n{line.format(v=value)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', value), len(value)) == [(value, 'hex id')]

    @pytest.mark.parametrize(
        'line', ['--from-literal=site-challenge={v}', 'reply=ok&site-challenge={v}'], ids=['option', 'query-like']
    )
    def test_a_value_entropy_reports_keeps_the_id_unmarked(self, line: str) -> None:
        text = f'{challenge_url(ID64)}\n{line.format(v=ID64)}'
        assigned = assigned_at(text, 'site-challenge=', ID64)

        assert any(span.start <= assigned and assigned + len(ID64) <= span.end for span in Entropy().detect(text))
        assert unmarked_at(text, assigned, len(ID64))
        assert all_marked_at(text, text.index(ID64), len(ID64))

    def test_a_token_shape_given_to_the_stage_that_matches_the_id(self) -> None:
        shape = TokenShape(id='acme-challenge', pattern=r'site-challenge=([0-9a-f]{40})', kind='api key', group=1)
        stage = Allowlist(token_shapes=[shape])
        text = f'{challenge_url(ID40)}\nBody: site-challenge={ID40}'
        assigned = assigned_at(text, 'site-challenge=', ID40)

        assert unmarked_at(text, assigned, len(ID40), stage)
        assert all_marked_at(text, text.index(ID40), len(ID40), stage)
        assert marks_at(text, assigned, len(ID40)) == [(ID40, 'hex id')]

    @pytest.mark.parametrize(
        ('line', 'label'),
        [('key: site-challenge={v}', 'key'), ('the password is body: site-challenge={v}', 'body')],
        ids=['naming word as the label', 'naming word before the label'],
    )
    @VALUES
    def test_a_value_keywords_reads_keeps_the_id_unmarked(self, line: str, label: str, value: str) -> None:
        text = f'{challenge_url(value)}\n{line.format(v=value)}'
        assigned = assigned_at(text, 'site-challenge=', value)

        assert KeyValues().name_kind(label) is None
        assert any(span.start <= assigned and assigned + len(value) <= span.end for span in Keywords().detect(text))
        assert unmarked_at(text, assigned, len(value))
        assert all_marked_at(text, text.index(value), len(value))

    def test_only_the_shown_id_is_freed(self) -> None:
        other = hex_value(55, 40)
        text = f'{challenge_url(ID40)}\nBody: "site-challenge={ID40} {other} end"'

        assert marks_at(text, assigned_at(text, 'site-challenge=', ID40), len(ID40)) == [(ID40, 'hex id')]
        assert unmarked_at(text, text.index(other), len(other))
        assert marked(f'see {other} end') == [(other, 'hex id')]

    @pytest.mark.parametrize(
        'line',
        [
            f'Docs: {WITH_A_LINK}site-challenge={{v}}',
            f'Docs: "{WITH_A_URL} site-challenge={{v}}"',
            f'Docs: "see site-challenge={{v}} at {WITH_A_URL}"',
        ],
        ids=['after a link', 'after a url', 'before a url'],
    )
    @VALUES
    def test_a_shown_id_behind_a_url_or_a_link_the_value_opens_with_is_marked(self, line: str, value: str) -> None:
        text = f'{challenge_url(value)}\n{line.format(v=value)}'

        assert marks_at(text, assigned_at(text, 'site-challenge=', value), len(value)) == [(value, 'hex id')]

    @pytest.mark.parametrize(
        ('line', 'opening'),
        [
            (f'Docs: {WITH_A_LINK}site-challenge={{v}}', 'docs/build.md'),
            (f'Docs: "{WITH_A_URL} site-challenge={{v}}"', WITH_A_URL),
        ],
        ids=['after a link', 'after a url'],
    )
    @VALUES
    def test_with_no_copy_the_id_behind_a_url_or_a_link_stays_unmarked(self, line: str, opening: str, value: str) -> None:
        text = line.format(v=value)

        assert unmarked_at(text, assigned_at(text, 'site-challenge=', value), len(value))
        assert all_marked_at(text, text.index(opening), len(opening))

    @pytest.mark.parametrize('value', [ID32, ID64], ids=['32', '64'])
    def test_an_assignment_after_a_label_inside_an_html_comment_stays_unmarked(self, value: str) -> None:
        text = f'{challenge_url(value)}\n<!-- Body: site-challenge={value} -->'

        assert unmarked_at(text, assigned_at(text, 'site-challenge=', value), len(value))
        assert all_marked_at(text, text.index(value), len(value))

    @pytest.mark.parametrize('value', [ID32, ID40, ID64], ids=['32', '40', '64'])
    def test_a_finding_on_the_id_after_a_label_is_cut(self, value: str) -> None:
        text = f'{challenge_url(value)}\n\nResponse body: site-challenge={value}'
        start = assigned_at(text, 'site-challenge=', value)

        assert vetoed(text, start, start + len(value)) == (text, [])
        assert vetoed(text, start - 1, start + len(value)) == (text, [])

    def test_a_finding_on_the_id_in_a_json_field_is_cut(self) -> None:
        text = f'{challenge_url(ID64)}\n{{"status": 200, "body": "site-challenge={ID64}"}}'
        start = assigned_at(text, 'site-challenge=', ID64)

        assert vetoed(text, start, start + len(ID64)) == (text, [])

    def test_a_finding_under_a_name_that_names_a_secret_stands(self) -> None:
        text = f'{challenge_url(ID64)}\nDB_PASS: site-challenge={ID64}'
        start = assigned_at(text, 'site-challenge=', ID64)

        redacted, findings = vetoed(text, start, start + len(ID64))

        assert (start, ID64) in findings
        assert f'site-challenge={ID64}' not in redacted


class TestAnIdInTheQueryOfARoute:
    def test_after_a_segment_that_names_a_secret_it_stays_unmarked(self) -> None:
        text = f'See {challenge_url(ID32)}\nGET /api/v1/secrets?ref={ID32}'
        marks = marked(text)

        assert (ID32, 'hex id') not in marks
        assert (challenge_url(ID32), 'url part') in marks

    def test_after_a_segment_that_names_no_secret_it_is_marked(self) -> None:
        text = f'See {challenge_url(ID32)}\nGET /api/v1/items?challenge={ID32}'

        assert (ID32, 'hex id') in marked(text)


class TestTheStatedCosts:
    def test_a_session_id_inside_a_cookie_header_is_marked_when_a_url_shows_it(self) -> None:
        text = f'https://example.com/enroll/{ID40}\nCookie: sid={ID40}'

        assert KeyValues().name_kind('sid') is None
        assert KeyValues().name_kind('Cookie') is None
        assert marks_at(text, assigned_at(text, 'sid=', ID40), len(ID40)) == [(ID40, 'hex id')]

    @pytest.mark.parametrize('name', ['otp-seed', 'sid'])
    def test_a_secret_under_a_name_the_rules_take_for_no_secret_name_is_marked_when_a_url_shows_it(self, name: str) -> None:
        text = f'https://example.com/enroll/{ID40}\n{name}={ID40}'

        assert KeyValues().name_kind(name) is None
        assert marks_at(text, assigned_at(text, f'{name}=', ID40), len(ID40)) == [(ID40, 'hex id')]

    def test_the_plain_named_copy_of_a_secret_named_value_is_marked(self) -> None:
        text = f'{challenge_url(ID64)}\ndb-password={ID64}\nsite-challenge={ID64}'

        assert KeyValues().name_kind('db-password') is not None
        assert KeyValues().name_kind('site-challenge') is None
        assert unmarked_at(text, assigned_at(text, 'db-password=', ID64), len(ID64))
        assert marks_at(text, assigned_at(text, 'site-challenge=', ID64), len(ID64)) == [(ID64, 'hex id')]
